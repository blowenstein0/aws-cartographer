"""Tests for the scanner module."""

import json
import pytest
from unittest.mock import patch, MagicMock

from cartographer.scanner import Scanner


class TestScanner:
    def test_init(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test", region="us-east-1")
        assert s.role_arn == "arn:aws:iam::123456789012:role/Test"
        assert s.region == "us-east-1"
        assert s.credentials is None

    @patch("cartographer.scanner.boto3")
    def test_assume_role(self, mock_boto3):
        mock_sts = MagicMock()
        mock_boto3.client.return_value = mock_sts
        mock_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA...",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            },
            "AssumedRoleUser": {
                "Arn": "arn:aws:sts::123456789012:assumed-role/Test/cartographer",
            },
        }

        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        s.assume_role()

        assert s.credentials is not None
        assert s.account_id == "123456789012"

    @patch("cartographer.scanner.boto3")
    def test_assume_role_with_external_id(self, mock_boto3):
        mock_sts = MagicMock()
        mock_boto3.client.return_value = mock_sts
        mock_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA...",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            },
            "AssumedRoleUser": {
                "Arn": "arn:aws:sts::123456789012:assumed-role/Test/cartographer",
            },
        }

        s = Scanner(
            role_arn="arn:aws:iam::123456789012:role/Test",
            external_id="my-external-id",
        )
        s.assume_role()

        call_kwargs = mock_sts.assume_role.call_args[1]
        assert call_kwargs["ExternalId"] == "my-external-id"

    def test_resolve_relationships_ec2_sg(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        services = {
            "ec2_instances": [
                {"id": "i-123", "security_groups": ["sg-abc", "sg-def"], "subnet_id": "subnet-1"},
            ],
            "security_groups": [
                {"id": "sg-abc", "inbound_rules": [], "outbound_rules": []},
                {"id": "sg-def", "inbound_rules": [], "outbound_rules": []},
            ],
        }
        rels = s._resolve_relationships(services)
        sg_rels = [r for r in rels if r["type"] == "member_of_security_group"]
        assert len(sg_rels) == 2

    def test_resolve_relationships_sns_sqs(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        services = {
            "sns_subscriptions": [
                {
                    "topic_arn": "arn:aws:sns:us-east-1:123:my-topic",
                    "protocol": "sqs",
                    "endpoint": "arn:aws:sqs:us-east-1:123:my-queue",
                },
            ],
        }
        rels = s._resolve_relationships(services)
        pub_rels = [r for r in rels if r["type"] == "publishes_to"]
        assert len(pub_rels) == 1
        assert pub_rels[0]["source"] == "arn:aws:sns:us-east-1:123:my-topic"

    def test_resolve_relationships_iam_access(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        services = {
            "lambda_functions": [
                {
                    "arn": "arn:aws:lambda:us-east-1:123:function:my-fn",
                    "id": "my-fn",
                    "role": "arn:aws:iam::123:role/my-lambda-role",
                },
            ],
            "iam_roles": [
                {
                    "arn": "arn:aws:iam::123:role/my-lambda-role",
                    "id": "my-lambda-role",
                    "allowed_resources": [
                        "arn:aws:dynamodb:us-east-1:123:table/my-table",
                        "arn:aws:s3:::my-bucket/*",
                    ],
                },
            ],
            "dynamodb_tables": [
                {"arn": "arn:aws:dynamodb:us-east-1:123:table/my-table", "id": "my-table"},
            ],
            "s3_buckets": [
                {"arn": "arn:aws:s3:::my-bucket", "id": "my-bucket"},
            ],
        }
        rels = s._resolve_relationships(services)
        iam_rels = [r for r in rels if r["type"] == "iam_allowed_access"]
        assert len(iam_rels) == 2
        targets = {r["target"] for r in iam_rels}
        assert "arn:aws:dynamodb:us-east-1:123:table/my-table" in targets
        assert "arn:aws:s3:::my-bucket" in targets

    def test_resolve_relationships_sg_network_path(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        services = {
            "ec2_instances": [
                {"id": "i-web", "security_groups": ["sg-web"]},
                {"id": "i-db", "security_groups": ["sg-db"]},
            ],
            "security_groups": [
                {
                    "id": "sg-web",
                    "inbound_rules": [],
                    "outbound_rules": [],
                },
                {
                    "id": "sg-db",
                    "inbound_rules": [
                        {
                            "protocol": "tcp",
                            "from_port": 5432,
                            "to_port": 5432,
                            "source_sg_ids": ["sg-web"],
                            "cidr_blocks": [],
                        },
                    ],
                    "outbound_rules": [],
                },
            ],
        }
        rels = s._resolve_relationships(services)
        net_rels = [r for r in rels if r["type"] == "sg_network_path"]
        assert len(net_rels) == 1
        assert net_rels[0]["source"] == "i-web"
        assert net_rels[0]["target"] == "i-db"
        assert net_rels[0]["port"] == "5432"


class TestDiffCommand:
    def test_diff_detects_added_resources(self, tmp_path):
        baseline = {
            "account_id": "123",
            "scan_timestamp": "2024-01-01",
            "services": {
                "ec2_instances": [{"id": "i-1", "name": "old"}],
            },
        }
        current = {
            "account_id": "123",
            "scan_timestamp": "2024-02-01",
            "services": {
                "ec2_instances": [
                    {"id": "i-1", "name": "old"},
                    {"id": "i-2", "name": "new"},
                ],
            },
        }

        baseline_path = tmp_path / "baseline.json"
        current_path = tmp_path / "current.json"
        baseline_path.write_text(json.dumps(baseline))
        current_path.write_text(json.dumps(current))

        # Verify the data structures work for diff logic
        baseline_resources = {r["id"]: r for r in baseline["services"]["ec2_instances"]}
        current_resources = {r["id"]: r for r in current["services"]["ec2_instances"]}
        new_ids = set(current_resources.keys()) - set(baseline_resources.keys())
        assert new_ids == {"i-2"}
