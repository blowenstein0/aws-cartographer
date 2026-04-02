"""Scan monitoring services: CloudWatch, CloudTrail, AWS Config, X-Ray, Health."""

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

        config_rules = self._scan_config_rules()
        if config_rules:
            results["config_rules"] = config_rules

        config_recorders = self._scan_config_recorders()
        if config_recorders:
            results["config_recorders"] = config_recorders

        xray_groups = self._scan_xray_groups()
        if xray_groups:
            results["xray_groups"] = xray_groups

        composite_alarms = self._scan_composite_alarms()
        if composite_alarms:
            results["composite_alarms"] = composite_alarms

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

    def _scan_config_rules(self):
        client = self.session.client("config", region_name=self.region)
        rules = []
        paginator = client.get_paginator("describe_config_rules")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for rule in page.get("ConfigRules", []):
                rules.append({
                    "arn": rule.get("ConfigRuleArn"),
                    "id": rule["ConfigRuleName"],
                    "type": "config_rule",
                    "region": self.region,
                    "name": rule["ConfigRuleName"],
                    "state": rule.get("ConfigRuleState"),
                    "source_owner": rule.get("Source", {}).get("Owner"),
                    "source_identifier": rule.get("Source", {}).get("SourceIdentifier"),
                    "compliance": rule.get("Compliance", {}).get("ComplianceType"),
                })
        return rules

    def _scan_config_recorders(self):
        client = self.session.client("config", region_name=self.region)
        recorders = []
        raw = self._safe_call(
            lambda: client.describe_configuration_recorders()["ConfigurationRecorders"],
            default=[],
        )
        statuses = self._safe_call(
            lambda: client.describe_configuration_recorder_status()["ConfigurationRecordersStatus"],
            default=[],
        )
        status_by_name = {s["name"]: s for s in statuses}
        for r in raw:
            name = r["name"]
            status = status_by_name.get(name, {})
            recorders.append({
                "id": name,
                "type": "config_recorder",
                "region": self.region,
                "name": name,
                "role_arn": r.get("roleARN"),
                "all_supported": r.get("recordingGroup", {}).get("allSupported", False),
                "include_global": r.get("recordingGroup", {}).get("includeGlobalResourceTypes", False),
                "recording": status.get("recording", False),
                "last_status": status.get("lastStatus"),
            })
        return recorders

    def _scan_xray_groups(self):
        client = self.session.client("xray", region_name=self.region)
        groups = []
        raw = self._safe_call(
            lambda: client.get_groups()["Groups"],
            default=[],
        )
        for g in raw:
            groups.append({
                "arn": g.get("GroupARN"),
                "id": g["GroupName"],
                "type": "xray_group",
                "region": self.region,
                "name": g["GroupName"],
                "filter_expression": g.get("FilterExpression"),
                "insights_enabled": g.get("InsightsConfiguration", {}).get("InsightsEnabled", False),
            })
        return groups

    def _scan_composite_alarms(self):
        cw = self.session.client("cloudwatch", region_name=self.region)
        alarms = []
        paginator = cw.get_paginator("describe_alarms")
        for page in self._safe_call(lambda: paginator.paginate(AlarmTypes=["CompositeAlarm"]), default=[]):
            for alarm in page.get("CompositeAlarms", []):
                alarms.append({
                    "arn": alarm.get("AlarmArn"),
                    "id": alarm["AlarmName"],
                    "type": "composite_alarm",
                    "region": self.region,
                    "name": alarm["AlarmName"],
                    "state": alarm.get("StateValue"),
                    "rule": alarm.get("AlarmRule"),
                    "actions": alarm.get("AlarmActions", []),
                })
        return alarms
