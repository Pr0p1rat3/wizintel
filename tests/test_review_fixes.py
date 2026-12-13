from __future__ import annotations

import csv
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from wizintel.cli import app
from wizintel.collectors.sherlock import SherlockCollector
from wizintel.collectors.subfinder import SubfinderCollector
from wizintel.config import WizIntelConfig
from wizintel.db.storage import Storage
from wizintel.orchestrator import run_scan
from wizintel.reports.csv_report import write_csv_report
from wizintel.schemas.collector import CollectorContext, CollectorResult
from wizintel.schemas.finding import Finding
from wizintel.schemas.target import Target
from wizintel.scoring import score_finding


@pytest.mark.parametrize(
    "kind,value",
    [
        ("domain", "example.com"),
        ("email", "a@example.com"),
        ("username", "alice"),
        ("github", "https://github.com/a/b"),
    ],
)
def test_scans_require_authorization(tmp_path, monkeypatch, kind, value):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["scan", kind, value])
    assert result.exit_code == 2
    assert "not authorized" in result.output
    assert not (tmp_path / "data").exists()


def test_sherlock_parses_standard_output(tmp_path: Path):
    collector = SherlockCollector()
    target = Target(type="username", value="alice", authorized=True)
    context = CollectorContext(scan_id="id", output_dir=tmp_path)
    assert collector.build_command(target, context) == ["sherlock", "alice", "--print-found"]
    findings = collector.parse_output("[+] GitHub: https://github.com/alice\n")
    assert len(findings) == 1
    assert findings[0].value == "https://github.com/alice"


@pytest.mark.parametrize("sensitive", [False, True])
@pytest.mark.parametrize("value", ["=1+1", "+SUM(A1)", "-1+2", "@SUM(A1)", "  =1+1", "\ttext"])
def test_csv_neutralizes_formula_cells(tmp_path: Path, sensitive: bool, value: str):
    finding = Finding(collector="test", finding_type="metadata", value=value, source=value)
    path = write_csv_report([finding], tmp_path / "report.csv", include_sensitive=sensitive)
    with path.open(newline="", encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert row["source"] == "'" + value
    assert row["redacted_value"] == "'" + value
    if sensitive:
        assert row["value"] == "'" + value


@pytest.mark.parametrize("verified,severity", [(True, "high"), (False, "medium")])
def test_secret_severity_uses_verification(verified: bool, severity: str):
    finding = Finding(
        collector="trufflehog",
        finding_type="secret_exposure",
        value="masked",
        tags=["credential-indicator"],
        evidence={"verified": verified},
    )
    assert score_finding(finding).severity == severity


def test_report_write_failure_marks_case_failed(tmp_path: Path):
    config = WizIntelConfig.model_validate({"app": {"data_dir": str(tmp_path)}})
    target = Target(type="domain", value="example.com", authorized=True)
    with (
        patch.object(
            SubfinderCollector,
            "run",
            return_value=CollectorResult(collector="subfinder", succeeded=True),
        ),
        patch("wizintel.orchestrator.write_csv_report", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        run_scan(target, config, collectors=[SubfinderCollector()])
    scan = Storage(config.db_path).get_latest_scan()
    assert scan is not None and scan.status == "failed"
    assert not (Path(scan.output_dir) / "findings.json").exists()
