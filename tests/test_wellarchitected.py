"""Tests for the Well-Architected audit engine."""

import json
import os
import pytest

from cartographer.wellarchitected import Auditor, Finding


def _make_inventory(**overrides):
    base = {
        "account_id": "123456789012",
        "scan_timestamp": "2024-01-15T10:00:00",
        "regions_scanned": ["us-east-1"],
        "services": {},
        "relationships": [],
    }
    base.update(overrides)
    return base


class TestAuditorLoading:
    def test_loads_checks(self):
        inv = _make_inventory()
        auditor = Auditor(inv)
        assert len(auditor.checks) > 50  # We defined 60+ checks

    def test_all_checks_have_required_fields(self):
        inv = _make_inventory()
        auditor = Auditor(inv)
        for check in auditor.checks:
            assert "id" in check, f"Check missing id: {check}"
            assert "title" in check
            assert "severity" in check
            assert check["severity"] in ("critical", "warning", "info")
            assert "pillar" in check
            assert "resource_type" in check
            assert "condition" in check
            assert "type" in check["condition"]


class TestSecurityChecks:
    def test_sg_open_ssh(self):
        inv = _make_inventory(services={
            "security_groups": [{
                "id": "sg-123",
                "name": "bad-sg",
                "region": "us-east-1",
                "inbound_rules": [{
                    "protocol": "tcp",
                    "from_port": 22,
                    "to_port": 22,
                    "source_sg_ids": [],
                    "cidr_blocks": ["0.0.0.0/0"],
                }],
                "outbound_rules": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        ssh_findings = [f for f in findings if f.check_id == "sg-open-ssh"]
        assert len(ssh_findings) == 1
        assert ssh_findings[0].severity == "critical"

    def test_sg_open_ssh_not_triggered_on_restricted(self):
        inv = _make_inventory(services={
            "security_groups": [{
                "id": "sg-123",
                "name": "good-sg",
                "region": "us-east-1",
                "inbound_rules": [{
                    "protocol": "tcp",
                    "from_port": 22,
                    "to_port": 22,
                    "source_sg_ids": [],
                    "cidr_blocks": ["10.0.0.0/8"],
                }],
                "outbound_rules": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        ssh_findings = [f for f in findings if f.check_id == "sg-open-ssh"]
        assert len(ssh_findings) == 0

    def test_sg_open_all_traffic(self):
        inv = _make_inventory(services={
            "security_groups": [{
                "id": "sg-bad",
                "name": "open-sg",
                "region": "us-east-1",
                "inbound_rules": [{
                    "protocol": "-1",
                    "from_port": None,
                    "to_port": None,
                    "source_sg_ids": [],
                    "cidr_blocks": ["0.0.0.0/0"],
                }],
                "outbound_rules": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        all_traffic = [f for f in findings if f.check_id == "sg-open-all-ports"]
        assert len(all_traffic) == 1

    def test_ec2_no_iam_role(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-123",
                "name": "no-role",
                "state": "running",
                "iam_role": None,
                "public_ip": None,
                "security_groups": [],
                "instance_type": "t3.micro",
                "region": "us-east-1",
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        no_role = [f for f in findings if f.check_id == "ec2-no-iam-role"]
        assert len(no_role) == 1

    def test_ec2_no_iam_role_skips_stopped(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-123",
                "name": "stopped",
                "state": "stopped",
                "iam_role": None,
                "public_ip": None,
                "security_groups": [],
                "instance_type": "t3.micro",
                "region": "us-east-1",
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        no_role = [f for f in findings if f.check_id == "ec2-no-iam-role"]
        assert len(no_role) == 0

    def test_iam_admin_access(self):
        inv = _make_inventory(services={
            "iam_roles": [{
                "arn": "arn:aws:iam::123:role/admin",
                "id": "admin",
                "name": "admin",
                "region": "global",
                "allowed_actions": ["*"],
                "allowed_resources": ["*"],
                "trust_policy_principals": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        admin = [f for f in findings if f.check_id == "iam-admin-access"]
        assert len(admin) == 1

    def test_s3_no_public_access_block(self):
        inv = _make_inventory(services={
            "s3_buckets": [{
                "id": "my-bucket",
                "arn": "arn:aws:s3:::my-bucket",
                "name": "my-bucket",
                "region": "us-east-1",
                "public_access_blocked": False,
                "encryption": "AES256",
                "versioning": "Enabled",
                "logging_enabled": True,
                "lifecycle_rules_count": 1,
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        pub = [f for f in findings if f.check_id == "s3-no-public-access-block"]
        assert len(pub) == 1

    def test_rds_not_encrypted(self):
        inv = _make_inventory(services={
            "rds_instances": [{
                "arn": "arn:aws:rds:us-east-1:123:db:mydb",
                "id": "mydb",
                "name": "mydb",
                "region": "us-east-1",
                "encrypted": False,
                "multi_az": True,
                "storage_type": "gp3",
                "publicly_accessible": False,
                "deletion_protection": True,
                "backup_retention_period": 7,
                "performance_insights_enabled": True,
                "auto_minor_version_upgrade": True,
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        enc = [f for f in findings if f.check_id == "rds-not-encrypted"]
        assert len(enc) == 1

    def test_cloudtrail_disabled(self):
        inv = _make_inventory(services={})
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        ct = [f for f in findings if f.check_id == "cloudtrail-disabled"]
        assert len(ct) == 1

    def test_vpc_no_flow_logs(self):
        inv = _make_inventory(services={
            "vpcs": [{
                "id": "vpc-123",
                "name": "main",
                "region": "us-east-1",
                "is_default": False,
                "flow_logs_enabled": False,
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["security"])
        fl = [f for f in findings if f.check_id == "vpc-no-flow-logs"]
        assert len(fl) == 1


class TestReliabilityChecks:
    def test_rds_no_multi_az(self):
        inv = _make_inventory(services={
            "rds_instances": [{
                "arn": "arn:aws:rds:us-east-1:123:db:mydb",
                "id": "mydb",
                "name": "mydb",
                "region": "us-east-1",
                "multi_az": False,
                "storage_type": "gp3",
                "encrypted": True,
                "publicly_accessible": False,
                "deletion_protection": True,
                "backup_retention_period": 7,
                "performance_insights_enabled": True,
                "auto_minor_version_upgrade": True,
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["reliability"])
        maz = [f for f in findings if f.check_id == "rds-no-multi-az"]
        assert len(maz) == 1

    def test_dynamodb_no_pitr(self):
        inv = _make_inventory(services={
            "dynamodb_tables": [{
                "arn": "arn:aws:dynamodb:us-east-1:123:table/t",
                "id": "my-table",
                "name": "my-table",
                "region": "us-east-1",
                "pitr_enabled": False,
                "billing_mode": "ON_DEMAND",
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["reliability"])
        pitr = [f for f in findings if f.check_id == "dynamodb-no-pitr"]
        assert len(pitr) == 1

    def test_single_az_deployment(self):
        inv = _make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "state": "running", "subnet_id": "subnet-a", "region": "us-east-1", "security_groups": [], "instance_type": "t3.micro"},
                {"id": "i-2", "state": "running", "subnet_id": "subnet-a", "region": "us-east-1", "security_groups": [], "instance_type": "t3.micro"},
            ],
            "subnets": [
                {"id": "subnet-a", "vpc_id": "vpc-1", "az": "us-east-1a"},
            ],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["reliability"])
        az = [f for f in findings if f.check_id == "single-az-ec2"]
        assert len(az) == 1

    def test_multi_az_deployment_passes(self):
        inv = _make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "state": "running", "subnet_id": "subnet-a", "region": "us-east-1", "security_groups": [], "instance_type": "t3.micro"},
                {"id": "i-2", "state": "running", "subnet_id": "subnet-b", "region": "us-east-1", "security_groups": [], "instance_type": "t3.micro"},
            ],
            "subnets": [
                {"id": "subnet-a", "vpc_id": "vpc-1", "az": "us-east-1a"},
                {"id": "subnet-b", "vpc_id": "vpc-1", "az": "us-east-1b"},
            ],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["reliability"])
        az = [f for f in findings if f.check_id == "single-az-ec2"]
        assert len(az) == 0


class TestPerformanceChecks:
    def test_ec2_previous_gen(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-old",
                "name": "legacy",
                "state": "running",
                "instance_type": "m4.large",
                "region": "us-east-1",
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["performance"])
        prev = [f for f in findings if f.check_id == "ec2-previous-gen"]
        assert len(prev) == 1

    def test_ec2_current_gen_passes(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-new",
                "name": "current",
                "state": "running",
                "instance_type": "m7i.large",
                "region": "us-east-1",
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["performance"])
        prev = [f for f in findings if f.check_id == "ec2-previous-gen"]
        assert len(prev) == 0

    def test_lambda_deprecated_runtime(self):
        inv = _make_inventory(services={
            "lambda_functions": [{
                "arn": "arn:aws:lambda:us-east-1:123:function:old",
                "id": "old-fn",
                "name": "old-fn",
                "region": "us-east-1",
                "runtime": "python3.7",
                "memory": 256,
                "timeout": 30,
                "architectures": ["x86_64"],
                "dlq_arn": "",
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["performance"])
        dep = [f for f in findings if f.check_id == "lambda-deprecated-runtime"]
        assert len(dep) == 1

    def test_lambda_minimum_memory(self):
        inv = _make_inventory(services={
            "lambda_functions": [{
                "arn": "arn:aws:lambda:us-east-1:123:function:tiny",
                "id": "tiny",
                "name": "tiny",
                "region": "us-east-1",
                "runtime": "python3.12",
                "memory": 128,
                "timeout": 30,
                "architectures": ["x86_64"],
                "dlq_arn": "",
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["performance"])
        mem = [f for f in findings if f.check_id == "lambda-minimum-memory"]
        assert len(mem) == 1


class TestCostChecks:
    def test_ec2_stopped(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-stopped",
                "name": "stopped-box",
                "state": "stopped",
                "instance_type": "t3.micro",
                "region": "us-east-1",
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["cost"])
        stopped = [f for f in findings if f.check_id == "ec2-stopped"]
        assert len(stopped) == 1

    def test_idle_load_balancer(self):
        inv = _make_inventory(services={
            "load_balancers": [{
                "arn": "arn:aws:elasticloadbalancing:us-east-1:123:lb/my-lb",
                "id": "my-lb",
                "name": "my-lb",
                "region": "us-east-1",
                "target_group_arns": [],
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["cost"])
        idle = [f for f in findings if f.check_id == "idle-load-balancer"]
        assert len(idle) == 1

    def test_unused_security_group(self):
        inv = _make_inventory(services={
            "security_groups": [
                {"id": "sg-used", "name": "used", "region": "us-east-1", "inbound_rules": [], "outbound_rules": []},
                {"id": "sg-unused", "name": "orphan", "region": "us-east-1", "inbound_rules": [], "outbound_rules": []},
            ],
            "ec2_instances": [
                {"id": "i-1", "security_groups": ["sg-used"], "state": "running", "region": "us-east-1"},
            ],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["cost"])
        unused = [f for f in findings if f.check_id == "unused-security-groups"]
        assert len(unused) == 1
        assert unused[0].resource_id == "sg-unused"


class TestCrossRefChecks:
    def test_vpc_single_az(self):
        inv = _make_inventory(services={
            "vpcs": [
                {"id": "vpc-1", "name": "single-az", "region": "us-east-1", "is_default": False, "flow_logs_enabled": True},
            ],
            "subnets": [
                {"id": "subnet-a", "vpc_id": "vpc-1", "az": "us-east-1a"},
                {"id": "subnet-b", "vpc_id": "vpc-1", "az": "us-east-1a"},
            ],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["reliability"])
        vpc_az = [f for f in findings if f.check_id == "vpc-single-az-subnets"]
        assert len(vpc_az) == 1

    def test_nat_gateway_count_high(self):
        inv = _make_inventory(services={
            "nat_gateways": [
                {"id": f"nat-{i}", "name": f"nat-{i}", "region": "us-east-1"} for i in range(5)
            ],
        })
        auditor = Auditor(inv)
        findings = auditor.audit(pillars=["cost"])
        nat = [f for f in findings if f.check_id == "excessive-nat-gateways"]
        assert len(nat) == 1


class TestFiltering:
    def test_filter_by_pillar(self):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-1", "name": "test", "state": "stopped",
                "instance_type": "m4.large", "region": "us-east-1",
                "security_groups": [], "public_ip": "1.2.3.4", "iam_role": None,
            }],
        })
        auditor = Auditor(inv)
        cost_only = auditor.audit(pillars=["cost"])
        all_findings = auditor.audit()
        assert len(cost_only) < len(all_findings)
        assert all(f.pillar == "cost" for f in cost_only)

    def test_filter_by_severity(self):
        inv = _make_inventory(services={})
        auditor = Auditor(inv)
        critical_only = auditor.audit(severities=["critical"])
        assert all(f.severity == "critical" for f in critical_only)


class TestReportGeneration:
    def test_generate_report(self, tmp_path):
        inv = _make_inventory(services={
            "ec2_instances": [{
                "id": "i-1", "name": "test", "state": "running",
                "instance_type": "m4.large", "region": "us-east-1",
                "iam_role": None, "public_ip": "1.2.3.4",
                "security_groups": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit()
        path = str(tmp_path / "action_items.md")
        auditor.generate_report(findings, path)

        assert os.path.exists(path)
        with open(path) as f:
            content = f.read()
        assert "Well-Architected Audit Report" in content
        assert "Action Items" in content
        assert "CRITICAL" in content or "WARNING" in content or "INFO" in content

    def test_summary(self):
        inv = _make_inventory(services={
            "security_groups": [{
                "id": "sg-1", "name": "open", "region": "us-east-1",
                "inbound_rules": [{
                    "protocol": "tcp", "from_port": 22, "to_port": 22,
                    "source_sg_ids": [], "cidr_blocks": ["0.0.0.0/0"],
                }],
                "outbound_rules": [],
            }],
        })
        auditor = Auditor(inv)
        findings = auditor.audit()
        summary = auditor.summary(findings)
        assert summary["total"] > 0
        assert "critical" in summary["by_severity"]

    def test_finding_to_dict(self):
        f = Finding(
            check_id="test", title="Test", severity="info",
            pillar="security", resource_type="ec2_instances",
            resource_id="i-1", resource_name="test",
            region="us-east-1", recommendation="Fix it",
            frameworks=["cis-3.0/1.1"],
        )
        d = f.to_dict()
        assert d["check_id"] == "test"
        assert d["frameworks"] == ["cis-3.0/1.1"]
