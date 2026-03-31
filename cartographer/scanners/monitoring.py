"""Scan monitoring services: CloudWatch, CloudTrail."""

from cartographer.scanners import BaseScanner


class MonitoringScanner(BaseScanner):
    def scan(self):
        results = {}

        alarms = self._scan_cloudwatch_alarms()
        if alarms:
            results["cloudwatch_alarms"] = alarms

        dashboards = self._scan_cloudwatch_dashboards()
        if dashboards:
            results["cloudwatch_dashboards"] = dashboards

        trails = self._scan_cloudtrail()
        if trails:
            results["cloudtrail_trails"] = trails

        log_groups = self._scan_log_groups()
        if log_groups:
            results["log_groups"] = log_groups

        return results

    def _scan_cloudwatch_alarms(self):
        cw = self.session.client("cloudwatch", region_name=self.region)
        alarms = []
        paginator = cw.get_paginator("describe_alarms")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for alarm in page.get("MetricAlarms", []):
                alarms.append({
                    "arn": alarm["AlarmArn"],
                    "id": alarm["AlarmName"],
                    "type": "cloudwatch_alarm",
                    "region": self.region,
                    "name": alarm["AlarmName"],
                    "state": alarm.get("StateValue"),
                    "metric": alarm.get("MetricName"),
                    "namespace": alarm.get("Namespace"),
                    "comparison": alarm.get("ComparisonOperator"),
                    "threshold": alarm.get("Threshold"),
                    "actions": alarm.get("AlarmActions", []),
                })
        return alarms

    def _scan_cloudwatch_dashboards(self):
        cw = self.session.client("cloudwatch", region_name=self.region)
        dashboards = []
        raw = self._safe_call(lambda: cw.list_dashboards()["DashboardEntries"], default=[])
        for d in raw:
            dashboards.append({
                "arn": d.get("DashboardArn"),
                "id": d["DashboardName"],
                "type": "cloudwatch_dashboard",
                "region": self.region,
                "name": d["DashboardName"],
                "size": d.get("Size"),
            })
        return dashboards

    def _scan_cloudtrail(self):
        ct = self.session.client("cloudtrail", region_name=self.region)
        trails = []
        raw = self._safe_call(lambda: ct.describe_trails()["trailList"], default=[])
        for trail in raw:
            # Only include trails homed in this region
            if trail.get("HomeRegion") != self.region:
                continue
            status = self._safe_call(
                lambda: ct.get_trail_status(Name=trail["TrailARN"]),
                default={},
            )
            trails.append({
                "arn": trail["TrailARN"],
                "id": trail["Name"],
                "type": "cloudtrail_trail",
                "region": self.region,
                "name": trail["Name"],
                "is_multi_region": trail.get("IsMultiRegionTrail"),
                "is_logging": status.get("IsLogging"),
                "s3_bucket": trail.get("S3BucketName"),
                "log_group": trail.get("CloudWatchLogsLogGroupArn"),
                "has_insight_selectors": trail.get("HasInsightSelectors"),
            })
        return trails

    def _scan_log_groups(self):
        logs = self.session.client("logs", region_name=self.region)
        groups = []
        paginator = logs.get_paginator("describe_log_groups")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for lg in page.get("logGroups", []):
                groups.append({
                    "arn": lg.get("arn"),
                    "id": lg["logGroupName"],
                    "type": "log_group",
                    "region": self.region,
                    "name": lg["logGroupName"],
                    "stored_bytes": lg.get("storedBytes"),
                    "retention_days": lg.get("retentionInDays"),
                })
        return groups
