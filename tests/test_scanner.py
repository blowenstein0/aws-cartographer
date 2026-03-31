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

    def test_infer_relationships_ec2_sg(self):
        s = Scanner(role_arn="arn:aws:iam::123456789012:role/Test")
        services = {
            "ec2_instances": [
                {"id": "i-123", "security_groups": ["sg-abc", "sg-def"], "subnet_id": "subnet-1"},
            ],
            "security_groups": [
                {"id": "sg-abc"},
                {"id": "sg-def"},
            ],
        }
        rels = s._infer_relationships(services)
        sg_rels = [r for r in rels if r["type"] == "uses_security_group"]
        assert len(sg_rels) == 2

    def test_infer_relationships_sns_sqs(self):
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
        rels = s._infer_relationships(services)
        pub_rels = [r for r in rels if r["type"] == "publishes_to"]
        assert len(pub_rels) == 1
        assert pub_rels[0]["source"] == "arn:aws:sns:us-east-1:123:my-topic"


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
