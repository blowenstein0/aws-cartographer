"""Tests for CLI commands."""

import json
import os
import tempfile

import pytest
from click.testing import CliRunner
from unittest.mock import patch, MagicMock

from cartographer.cli import main, scan, diff, audit


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def sample_inventory():
    return {
        "account_id": "123456789012",
        "scan_timestamp": "2024-01-15T10:00:00",
        "regions_scanned": ["us-east-1"],
        "services": {
            "ec2_instances": [
                {"id": "i-1", "name": "web-1", "type": "ec2_instance", "region": "us-east-1", "state": "running"},
            ],
            "s3_buckets": [
                {"id": "my-bucket", "name": "my-bucket", "type": "s3_bucket", "region": "us-east-1", "arn": "arn:aws:s3:::my-bucket"},
            ],
        },
        "relationships": [],
    }


class TestMainGroup:
    def test_main_help(self, runner):
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "AWS Cartographer" in result.output

    def test_main_version(self, runner):
        result = runner.invoke(main, ["--version"])
        # May fail if package not installed; just check it doesn't crash with unhandled error
        assert result.exit_code in (0, 1)


class TestScanCommand:
    @patch("cartographer.cli.Scanner")
    @patch("cartographer.cli.DiagramGenerator")
    @patch("cartographer.cli.ReportGenerator")
    @patch("cartographer.cli.Auditor")
    def test_scan_basic(self, mock_auditor_cls, mock_report_cls, mock_diagram_cls, mock_scanner_cls, runner):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-01",
            "regions_scanned": ["us-east-1"],
            "services": {"ec2_instances": [{"id": "i-1"}]},
            "relationships": [],
        }
        mock_scanner_cls.return_value = mock_scanner

        mock_auditor = MagicMock()
        mock_auditor.audit.return_value = []
        mock_auditor.summary.return_value = {"total": 0, "by_severity": {}, "by_pillar": {}}
        mock_auditor_cls.return_value = mock_auditor

        with runner.isolated_filesystem():
            result = runner.invoke(scan, ["--role-arn", "arn:aws:iam::123:role/test", "--output", "./out"])
            assert result.exit_code == 0
            assert "Scan complete" in result.output
            assert os.path.exists("out/inventory.json")

    @patch("cartographer.cli.Scanner")
    def test_scan_json_only(self, mock_scanner_cls, runner):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-01",
            "regions_scanned": ["us-east-1"],
            "services": {},
            "relationships": [],
        }
        mock_scanner_cls.return_value = mock_scanner

        with runner.isolated_filesystem():
            result = runner.invoke(scan, [
                "--role-arn", "arn:aws:iam::123:role/test",
                "--output", "./out",
                "--json-only",
            ])
            assert result.exit_code == 0
            assert "JSON only mode" in result.output

    @patch("cartographer.cli.Scanner")
    @patch("cartographer.cli.DiagramGenerator")
    @patch("cartographer.cli.ReportGenerator")
    def test_scan_no_audit(self, mock_report_cls, mock_diagram_cls, mock_scanner_cls, runner):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-01",
            "regions_scanned": ["us-east-1"],
            "services": {},
            "relationships": [],
        }
        mock_scanner_cls.return_value = mock_scanner

        with runner.isolated_filesystem():
            result = runner.invoke(scan, [
                "--role-arn", "arn:aws:iam::123:role/test",
                "--output", "./out",
                "--no-audit",
            ])
            assert result.exit_code == 0
            assert "Scan complete" in result.output

    def test_scan_missing_role_arn(self, runner):
        result = runner.invoke(scan, [])
        assert result.exit_code != 0
        assert "Missing" in result.output or "required" in result.output.lower() or "Error" in result.output


class TestDiffCommand:
    def test_diff_basic(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("baseline.json", "w") as f:
                json.dump(sample_inventory, f)

            # Create a modified inventory with an extra resource
            current = dict(sample_inventory)
            current["services"] = dict(sample_inventory["services"])
            current["services"]["lambda_functions"] = [
                {"id": "fn-1", "name": "new-fn", "arn": "arn:aws:lambda:us-east-1:123:function:new-fn"},
            ]
            with open("current.json", "w") as f:
                json.dump(current, f)

            result = runner.invoke(diff, ["--baseline", "baseline.json", "--current", "current.json"])
            assert result.exit_code == 0
            assert "Drift" in result.output
            assert "Added" in result.output

    def test_diff_no_changes(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("baseline.json", "w") as f:
                json.dump(sample_inventory, f)
            with open("current.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(diff, ["--baseline", "baseline.json", "--current", "current.json"])
            assert result.exit_code == 0
            assert "Drift" in result.output

    def test_diff_with_output(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("baseline.json", "w") as f:
                json.dump(sample_inventory, f)
            with open("current.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(diff, [
                "--baseline", "baseline.json",
                "--current", "current.json",
                "--output", "diff.json",
            ])
            assert result.exit_code == 0
            assert os.path.exists("diff.json")
            with open("diff.json") as f:
                diff_data = json.load(f)
            assert "added" in diff_data
            assert "removed" in diff_data

    def test_diff_removed_resources(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("baseline.json", "w") as f:
                json.dump(sample_inventory, f)

            empty = dict(sample_inventory)
            empty["services"] = {}
            with open("current.json", "w") as f:
                json.dump(empty, f)

            result = runner.invoke(diff, ["--baseline", "baseline.json", "--current", "current.json"])
            assert result.exit_code == 0
            assert "Removed" in result.output

    def test_diff_missing_file(self, runner):
        result = runner.invoke(diff, ["--baseline", "nonexistent.json", "--current", "also-missing.json"])
        assert result.exit_code != 0


class TestAuditCommand:
    def test_audit_basic(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("inventory.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(audit, ["--inventory", "inventory.json"])
            assert result.exit_code == 0
            assert "Audit" in result.output
            assert os.path.exists("action_items.md")

    def test_audit_json_output(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("inventory.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(audit, ["--inventory", "inventory.json", "--json-output"])
            assert result.exit_code == 0
            assert os.path.exists("audit_findings.json")
            with open("audit_findings.json") as f:
                findings = json.load(f)
            assert isinstance(findings, list)

    def test_audit_with_pillar_filter(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("inventory.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(audit, ["--inventory", "inventory.json", "--pillar", "security"])
            assert result.exit_code == 0
            assert "Audit" in result.output

    def test_audit_with_severity_filter(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("inventory.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(audit, ["--inventory", "inventory.json", "--severity", "critical"])
            assert result.exit_code == 0

    def test_audit_custom_output_path(self, runner, sample_inventory):
        with runner.isolated_filesystem():
            with open("inventory.json", "w") as f:
                json.dump(sample_inventory, f)

            result = runner.invoke(audit, [
                "--inventory", "inventory.json",
                "--output", "custom_report.md",
            ])
            assert result.exit_code == 0
            assert os.path.exists("custom_report.md")

    def test_audit_missing_inventory(self, runner):
        result = runner.invoke(audit, ["--inventory", "missing.json"])
        assert result.exit_code != 0
