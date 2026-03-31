"""Tests for the report generator."""

import os
import pytest

from cartographer.report import ReportGenerator


class TestReportGenerator:
    def _make_inventory(self, **overrides):
        base = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-15T10:00:00",
            "regions_scanned": ["us-east-1"],
            "services": {},
            "relationships": [],
        }
        base.update(overrides)
        return base

    def test_empty_inventory(self, tmp_path):
        inv = self._make_inventory()
        gen = ReportGenerator(inv)
        path = str(tmp_path / "report.md")
        gen.generate(path)
        assert os.path.exists(path)
        with open(path) as f:
            content = f.read()
        assert "123456789012" in content
        assert "Total resources discovered: 0" in content

    def test_observations_public_ec2(self, tmp_path):
        inv = self._make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "name": "web", "public_ip": "1.2.3.4", "state": "running"},
            ],
        })
        gen = ReportGenerator(inv)
        path = str(tmp_path / "report.md")
        gen.generate(path)
        with open(path) as f:
            content = f.read()
        assert "public IP" in content.lower() or "public_ip" in content.lower() or "i-1" in content

    def test_observations_no_cloudtrail(self, tmp_path):
        inv = self._make_inventory(services={
            "ec2_instances": [{"id": "i-1", "name": "test", "state": "running"}],
        })
        gen = ReportGenerator(inv)
        obs = gen._generate_observations()
        assert any("CloudTrail" in o for o in obs)

    def test_observations_stopped_instances(self, tmp_path):
        inv = self._make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "name": "stopped-box", "state": "stopped"},
            ],
        })
        gen = ReportGenerator(inv)
        obs = gen._generate_observations()
        assert any("stopped" in o.lower() for o in obs)
