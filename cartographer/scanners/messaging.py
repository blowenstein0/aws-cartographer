"""Scan messaging services: SQS, SNS, EventBridge, Step Functions, Kinesis."""

from cartographer.scanners import BaseScanner


class MessagingScanner(BaseScanner):
    def scan(self):
        results = {}

        queues = self._scan_sqss()
        if queues:
            results["sqs_queues"] = queues

        topics, subscriptions = self._scan_sns()
        if topics:
            results["sns_topics"] = topics
        if subscriptions:
            results["sns_subscriptions"] = subscriptions

        rules = self._scan_eventbridge()
        if rules:
            results["eventbridge_rules"] = rules

        state_machines = self._scan_step_functions()
        if state_machines:
            results["step_functions"] = state_machines

        streams = self._scan_kinesis()
        if streams:
            results["kinesis_streams"] = streams

        return results

    def _scan_sqss(self):
        sqs = self.session.client("sqs", region_name=self.region)
        queues = []
        urls = self._safe_call(lambda: sqs.list_queues().get("QueueUrls", []), default=[])
        for url in urls:
            attrs = self._safe_call(
                lambda: sqs.get_queue_attributes(
                    QueueUrl=url,
                    AttributeNames=["All"],
                )["Attributes"],
                default={},
            )
            name = url.split("/")[-1]
            queues.append({
                "arn": attrs.get("QueueArn", ""),
                "id": name,
                "type": "sqs_queue",
                "region": self.region,
                "name": name,
                "url": url,
                "fifo": name.endswith(".fifo"),
                "approximate_messages": int(attrs.get("ApproximateNumberOfMessages", 0)),
                "dlq_arn": attrs.get("RedrivePolicy", ""),
                "visibility_timeout": attrs.get("VisibilityTimeout"),
            })
        return queues

    def _scan_sns(self):
        sns = self.session.client("sns", region_name=self.region)
        topics = []
        subscriptions = []

        topic_arns = []
        paginator = sns.get_paginator("list_topics")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for t in page.get("Topics", []):
                topic_arns.append(t["TopicArn"])
                name = t["TopicArn"].split(":")[-1]
                topics.append({
                    "arn": t["TopicArn"],
                    "id": name,
                    "type": "sns_topic",
                    "region": self.region,
                    "name": name,
                })

        # Get subscriptions
        paginator = sns.get_paginator("list_subscriptions")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for sub in page.get("Subscriptions", []):
                if sub.get("SubscriptionArn") != "PendingConfirmation":
                    subscriptions.append({
                        "arn": sub.get("SubscriptionArn"),
                        "id": sub.get("SubscriptionArn", "").split(":")[-1],
                        "type": "sns_subscription",
                        "region": self.region,
                        "topic_arn": sub.get("TopicArn"),
                        "protocol": sub.get("Protocol"),
                        "endpoint": sub.get("Endpoint"),
                    })

        return topics, subscriptions

    def _scan_eventbridge(self):
        eb = self.session.client("events", region_name=self.region)
        rules = []
        raw = self._safe_call(lambda: eb.list_rules()["Rules"], default=[])
        for rule in raw:
            targets = self._safe_call(
                lambda: eb.list_targets_by_rule(Rule=rule["Name"])["Targets"],
                default=[],
            )
            rules.append({
                "arn": rule.get("Arn"),
                "id": rule["Name"],
                "type": "eventbridge_rule",
                "region": self.region,
                "name": rule["Name"],
                "state": rule.get("State"),
                "schedule": rule.get("ScheduleExpression"),
                "event_pattern": rule.get("EventPattern"),
                "targets": [{"arn": t["Arn"], "id": t["Id"]} for t in targets],
            })
        return rules

    def _scan_step_functions(self):
        sfn = self.session.client("stepfunctions", region_name=self.region)
        machines = []
        raw = self._safe_call(lambda: sfn.list_state_machines()["stateMachines"], default=[])
        for sm in raw:
            info = self._safe_call(
                lambda: sfn.describe_state_machine(stateMachineArn=sm["stateMachineArn"]),
                default={},
            )
            machines.append({
                "arn": sm["stateMachineArn"],
                "id": sm["name"],
                "type": "step_function",
                "region": self.region,
                "name": sm["name"],
                "status": info.get("status"),
                "definition_type": info.get("type"),
                "role_arn": info.get("roleArn"),
            })
        return machines

    def _scan_kinesis(self):
        kinesis = self.session.client("kinesis", region_name=self.region)
        streams = []
        raw = self._safe_call(lambda: kinesis.list_streams()["StreamNames"], default=[])
        for name in raw:
            info = self._safe_call(
                lambda: kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
                default={},
            )
            streams.append({
                "arn": info.get("StreamARN"),
                "id": name,
                "type": "kinesis_stream",
                "region": self.region,
                "name": name,
                "status": info.get("StreamStatus"),
                "shard_count": info.get("OpenShardCount"),
                "retention_hours": info.get("RetentionPeriodHours"),
                "stream_mode": info.get("StreamModeDetails", {}).get("StreamMode"),
            })
        return streams
