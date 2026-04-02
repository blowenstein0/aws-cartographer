"""Tests for MonitoringScanner using moto AWS mocks."""

import boto3
import pytest
from moto import mock_aws

from cartographer.scanners.monitoring import MonitoringScanner


@pytest.fixture
def aws_session():
    return boto3.Session(region_name="us-east-1")


class TestCloudWatchAlarmScanning:
    @mock_aws
    def test_scan_cloudwatch_alarms(self, aws_session):
        cw = aws_session.client("cloudwatch", region_name="us-east-1")
        cw.put_metric_alarm(
            AlarmName="high-cpu",
            MetricName="CPUUtilization",
            Namespace="AWS/EC2",
            Statistic="Average",
            Period=300,
            EvaluationPeriods=1,
            Threshold=90.0,
            ComparisonOperator="GreaterThanThreshold",
        )

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "cloudwatch_alarms" in results
        alarms = results["cloudwatch_alarms"]
        assert len(alarms) == 1
        alarm = alarms[0]
        assert alarm["name"] == "high-cpu"
        assert alarm["type"] == "cloudwatch_alarm"
        assert alarm["metric"] == "CPUUtilization"
        assert alarm["namespace"] == "AWS/EC2"
        assert alarm["threshold"] == 90.0
        assert "arn" in alarm

    @mock_aws
    def test_scan_no_alarms(self, aws_session):
        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "cloudwatch_alarms" not in results

    @mock_aws
    def test_scan_multiple_alarms(self, aws_session):
        cw = aws_session.client("cloudwatch", region_name="us-east-1")
        for i in range(5):
            cw.put_metric_alarm(
                AlarmName=f"alarm-{i}",
                MetricName="CPUUtilization",
                Namespace="AWS/EC2",
                Statistic="Average",
                Period=300,
                EvaluationPeriods=1,
                Threshold=80.0,
                ComparisonOperator="GreaterThanThreshold",
            )

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["cloudwatch_alarms"]) == 5


class TestCloudWatchDashboardScanning:
    @mock_aws
    def test_scan_dashboards(self, aws_session):
        cw = aws_session.client("cloudwatch", region_name="us-east-1")
        cw.put_dashboard(
            DashboardName="test-dashboard",
            DashboardBody='{"widgets":[]}',
        )

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "cloudwatch_dashboards" in results
        dashboards = results["cloudwatch_dashboards"]
        assert len(dashboards) == 1
        assert dashboards[0]["name"] == "test-dashboard"
        assert dashboards[0]["type"] == "cloudwatch_dashboard"

    @mock_aws
    def test_scan_no_dashboards(self, aws_session):
        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "cloudwatch_dashboards" not in results


class TestCloudTrailScanning:
    @mock_aws
    def test_scan_cloudtrail_trails(self, aws_session):
        s3 = aws_session.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="trail-bucket")

        ct = aws_session.client("cloudtrail", region_name="us-east-1")
        ct.create_trail(
            Name="test-trail",
            S3BucketName="trail-bucket",
            IsMultiRegionTrail=True,
        )
        ct.start_logging(Name="test-trail")

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "cloudtrail_trails" in results
        trails = results["cloudtrail_trails"]
        assert len(trails) == 1
        trail = trails[0]
        assert trail["name"] == "test-trail"
        assert trail["type"] == "cloudtrail_trail"
        assert trail["is_multi_region"] is True
        assert trail["s3_bucket"] == "trail-bucket"

    @mock_aws
    def test_scan_no_trails(self, aws_session):
        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "cloudtrail_trails" not in results


class TestLogGroupScanning:
    @mock_aws
    def test_scan_log_groups(self, aws_session):
        logs = aws_session.client("logs", region_name="us-east-1")
        logs.create_log_group(logGroupName="/aws/lambda/test")
        logs.put_retention_policy(logGroupName="/aws/lambda/test", retentionInDays=30)

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "log_groups" in results
        groups = results["log_groups"]
        assert len(groups) == 1
        assert groups[0]["name"] == "/aws/lambda/test"
        assert groups[0]["type"] == "log_group"
        assert groups[0]["retention_days"] == 30

    @mock_aws
    def test_scan_no_log_groups(self, aws_session):
        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "log_groups" not in results

    @mock_aws
    def test_scan_multiple_log_groups(self, aws_session):
        logs = aws_session.client("logs", region_name="us-east-1")
        for i in range(4):
            logs.create_log_group(logGroupName=f"/app/service-{i}")

        scanner = MonitoringScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["log_groups"]) == 4
