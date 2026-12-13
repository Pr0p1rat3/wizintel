from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from wizintel.cli import app
from wizintel.collectors.base import BaseCollector
from wizintel.collectors.spiderfoot import SpiderFootCollector
from wizintel.collectors.subfinder import SubfinderCollector
from wizintel.collectors.trufflehog import TruffleHogCollector
from wizintel.config import WizIntelConfig, load_config
from wizintel.db.storage import Storage
from wizintel.orchestrator import run_scan
from wizintel.schemas.collector import CollectorContext
from wizintel.schemas.target import Target
from wizintel.utils.subprocess_runner import SubprocessResult


def test_spiderfoot_default_and_explicit_enable(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yml"
    config_file.write_text("app:\n  data_dir: data\n")
    assert not load_config(config_file).collector_settings("spiderfoot").enabled
    config_file.write_text("collectors:\n  spiderfoot:\n    timeout_seconds: 20\n")
    assert not load_config(config_file).collector_settings("spiderfoot").enabled
    config = WizIntelConfig.model_validate({"collectors": {"spiderfoot": {"enabled": True}}})
    context = CollectorContext(scan_id="case", output_dir=tmp_path)
    target = Target(type="domain", value="example.com", authorized=True)
    with patch("wizintel.collectors.base.run_command", side_effect=AssertionError):
        result = SpiderFootCollector().run(target, config, context)
    assert not result.succeeded
    assert "not implemented" in result.warnings[0]
    assert not result.command


def test_trufflehog_disables_verification(tmp_path: Path) -> None:
    target = Target(type="github_repo", value="https://github.com/a/b", authorized=True)
    context = CollectorContext(scan_id="case", output_dir=tmp_path)
    assert "--no-verification" in TruffleHogCollector().build_command(target, context)


@pytest.mark.parametrize("returncode,timed_out", [(1, False), (124, True)])
def test_failed_command_preserves_output(tmp_path: Path, returncode: int, timed_out: bool) -> None:
    target = Target(type="domain", value="example.com", authorized=True)
    context = CollectorContext(scan_id="case", output_dir=tmp_path)
    output = SubprocessResult([], returncode, '{"host":"a.example.com"}', "error", timed_out)
    with patch.object(SubfinderCollector, "is_available", return_value=True):
        result = SubfinderCollector().run(
            target, WizIntelConfig(), context, runner=lambda *args, **kwargs: output
        )
    assert not result.succeeded
    assert result.errors
    assert result.findings[0].value == "a.example.com"


@pytest.mark.parametrize(
    "availability,expected",
    [([], "failed"), ([False], "failed"), ([True, False], "partial"), ([True], "completed")],
)
def test_scan_statuses_are_persisted(
    tmp_path: Path, availability: list[bool], expected: str
) -> None:
    config = WizIntelConfig.model_validate({"app": {"data_dir": str(tmp_path)}})
    target = Target(type="domain", value="example.com", authorized=True)
    collectors = [SubfinderCollector() for _ in availability]
    successful = SubprocessResult([], 0, '{"host":"a.example.com"}', "")
    with (
        patch.object(SubfinderCollector, "is_available", side_effect=availability),
        patch("wizintel.collectors.base.run_command", return_value=successful),
    ):
        # The default runner is bound at definition time, so substitute it explicitly.
        from wizintel.collectors import base

        original_run = BaseCollector.run

        def run_with_fixture(self, target, app_config, context, *, logger=None):
            return original_run(
                self,
                target,
                app_config,
                context,
                logger=logger,
                runner=lambda *args, **kwargs: successful,
            )

        with patch.object(base.BaseCollector, "run", run_with_fixture):
            execution = run_scan(target, config, collectors=collectors)
    assert execution.scan.status == expected
    stored = Storage(config.db_path).get_scan(execution.scan.id)
    assert stored is not None and stored.status == expected


@pytest.mark.parametrize(
    "availability,exit_code,status",
    [([False], 1, "failed"), ([True, False], 1, "partial"), ([True], 0, "completed")],
)
def test_cli_returns_scan_status(tmp_path, monkeypatch, availability, exit_code, status) -> None:
    monkeypatch.chdir(tmp_path)
    selected = [SubfinderCollector() for _ in availability]
    successful = SubprocessResult([], 0, "", "")
    original_run = BaseCollector.run

    def run_with_fixture(self, target, app_config, context, *, logger=None):
        return original_run(
            self,
            target,
            app_config,
            context,
            logger=logger,
            runner=lambda *args, **kwargs: successful,
        )

    with (
        patch("wizintel.orchestrator.collectors_for_target", return_value=selected),
        patch.object(SubfinderCollector, "is_available", side_effect=availability),
        patch.object(BaseCollector, "run", run_with_fixture),
    ):
        result = CliRunner().invoke(app, ["scan", "domain", "example.com", "--authorized"])
    assert result.exit_code == exit_code
    assert f"Scan {status}:" in result.output
