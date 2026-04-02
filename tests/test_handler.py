"""Tests for Lambda handler."""

import json
import os
import pytest
from unittest.mock import patch, MagicMock


class TestLambdaHandler:
    def _make_inventory(self):
        return {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-15T10:00:00",
            "regions_scanned": ["us-east-1"],
            "services": {
                "ec2_instances": [{"id": "i-1", "name": "web"}],
                "s3_buckets": [{"id": "bucket", "name": "bucket"}],
            },
            "relationships": [],
        }

    @patch.dict(os.environ, {
        "TARGET_ROLE_ARN": "arn:aws:iam::123:role/scan",
        "RESULTS_BUCKET": "results-bucket",
    })
    @patch("handler.ReportGenerator")
    @patch("handler.Scanner")
    @patch("handler.boto3")
    def test_handler_basic(self, mock_boto3, mock_scanner_cls, mock_report_cls):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = self._make_inventory()
        mock_scanner_cls.return_value = mock_scanner

        mock_s3 = MagicMock()
        mock_boto3.client.return_value = mock_s3

        from handler import lambda_handler
        result = lambda_handler({}, None)

        assert result["statusCode"] == 200
        body = json.loads(result["body"])
        assert body["account_id"] == "123456789012"
        assert body["resource_count"] == 2

        mock_scanner.assume_role.assert_called_once()
        mock_scanner.discover_regions.assert_called_once()

    @patch.dict(os.environ, {
        "TARGET_ROLE_ARN": "arn:aws:iam::123:role/scan",
        "RESULTS_BUCKET": "results-bucket",
        "NOTIFICATION_TOPIC_ARN": "arn:aws:sns:us-east-1:123:notify",
    })
    @patch("handler.ReportGenerator")
    @patch("handler.Scanner")
    @patch("handler.boto3")
    def test_handler_with_notification(self, mock_boto3, mock_scanner_cls, mock_report_cls):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = self._make_inventory()
        mock_scanner_cls.return_value = mock_scanner

        mock_s3 = MagicMock()
        mock_sns = MagicMock()
        mock_boto3.client.side_effect = lambda svc: mock_s3 if svc == "s3" else mock_sns

        from handler import lambda_handler
        result = lambda_handler({}, None)

        assert result["statusCode"] == 200
        mock_sns.publish.assert_called_once()
        call_kwargs = mock_sns.publish.call_args[1]
        assert "arn:aws:sns:us-east-1:123:notify" == call_kwargs["TopicArn"]
        assert "Cartographer Scan Complete" in call_kwargs["Subject"]

    @patch.dict(os.environ, {
        "TARGET_ROLE_ARN": "arn:aws:iam::123:role/scan",
        "RESULTS_BUCKET": "results-bucket",
    })
    @patch("handler.ReportGenerator")
    @patch("handler.Scanner")
    @patch("handler.boto3")
    def test_handler_uploads_to_s3(self, mock_boto3, mock_scanner_cls, mock_report_cls):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = self._make_inventory()
        mock_scanner_cls.return_value = mock_scanner

        mock_s3 = MagicMock()
        mock_boto3.client.return_value = mock_s3

        from handler import lambda_handler
        result = lambda_handler({}, None)

        assert result["statusCode"] == 200
        # Should upload inventory.json and report.md
        assert mock_s3.upload_file.call_count == 2
        upload_calls = mock_s3.upload_file.call_args_list
        buckets = [call[0][1] for call in upload_calls]
        assert all(b == "results-bucket" for b in buckets)
        keys = [call[0][2] for call in upload_calls]
        assert any("inventory.json" in k for k in keys)
        assert any("report.md" in k for k in keys)

    @patch.dict(os.environ, {
        "TARGET_ROLE_ARN": "arn:aws:iam::123:role/scan",
        "RESULTS_BUCKET": "results-bucket",
    })
    @patch("handler.ReportGenerator")
    @patch("handler.Scanner")
    @patch("handler.boto3")
    def test_handler_empty_inventory(self, mock_boto3, mock_scanner_cls, mock_report_cls):
        mock_scanner = MagicMock()
        mock_scanner.discover_regions.return_value = ["us-east-1"]
        mock_scanner.scan_all.return_value = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-15T10:00:00",
            "regions_scanned": ["us-east-1"],
            "services": {},
            "relationships": [],
        }
        mock_scanner_cls.return_value = mock_scanner

        mock_s3 = MagicMock()
        mock_boto3.client.return_value = mock_s3

        from handler import lambda_handler
        result = lambda_handler({}, None)

        assert result["statusCode"] == 200
        body = json.loads(result["body"])
        assert body["resource_count"] == 0
