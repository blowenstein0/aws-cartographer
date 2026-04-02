"""Tests for MessagingScanner using moto AWS mocks."""

import boto3
import pytest
from moto import mock_aws

from cartographer.scanners.messaging import MessagingScanner


@pytest.fixture
def aws_session():
    return boto3.Session(region_name="us-east-1")


class TestSQSScanning:
    @mock_aws
    def test_scan_sqs_queues(self, aws_session):
        sqs = aws_session.client("sqs", region_name="us-east-1")
        sqs.create_queue(QueueName="test-queue")

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "sqs_queues" in results
        queues = results["sqs_queues"]
        assert len(queues) == 1
        q = queues[0]
        assert q["name"] == "test-queue"
        assert q["type"] == "sqs_queue"
        assert q["fifo"] is False
        assert "url" in q
        assert "arn" in q

    @mock_aws
    def test_scan_sqs_fifo_queue(self, aws_session):
        sqs = aws_session.client("sqs", region_name="us-east-1")
        sqs.create_queue(
            QueueName="test-queue.fifo",
            Attributes={"FifoQueue": "true"},
        )

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert results["sqs_queues"][0]["fifo"] is True
        assert results["sqs_queues"][0]["name"] == "test-queue.fifo"

    @mock_aws
    def test_scan_sqs_no_queues(self, aws_session):
        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "sqs_queues" not in results

    @mock_aws
    def test_scan_multiple_sqs_queues(self, aws_session):
        sqs = aws_session.client("sqs", region_name="us-east-1")
        for i in range(4):
            sqs.create_queue(QueueName=f"queue-{i}")

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["sqs_queues"]) == 4


class TestSNSScanning:
    @mock_aws
    def test_scan_sns_topics(self, aws_session):
        sns = aws_session.client("sns", region_name="us-east-1")
        sns.create_topic(Name="test-topic")

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "sns_topics" in results
        topics = results["sns_topics"]
        assert len(topics) == 1
        assert topics[0]["name"] == "test-topic"
        assert topics[0]["type"] == "sns_topic"
        assert "arn" in topics[0]

    @mock_aws
    def test_scan_sns_with_sqs_subscription(self, aws_session):
        sns = aws_session.client("sns", region_name="us-east-1")
        sqs = aws_session.client("sqs", region_name="us-east-1")

        topic = sns.create_topic(Name="test-topic")
        topic_arn = topic["TopicArn"]

        queue = sqs.create_queue(QueueName="sub-queue")
        queue_url = queue["QueueUrl"]
        attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])
        queue_arn = attrs["Attributes"]["QueueArn"]

        sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn)

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "sns_subscriptions" in results
        subs = results["sns_subscriptions"]
        assert len(subs) == 1
        assert subs[0]["protocol"] == "sqs"
        assert subs[0]["endpoint"] == queue_arn
        assert subs[0]["topic_arn"] == topic_arn

    @mock_aws
    def test_scan_sns_no_topics(self, aws_session):
        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "sns_topics" not in results


class TestEventBridgeScanning:
    @mock_aws
    def test_scan_eventbridge_rules(self, aws_session):
        eb = aws_session.client("events", region_name="us-east-1")
        eb.put_rule(
            Name="test-rule",
            ScheduleExpression="rate(1 hour)",
            State="ENABLED",
        )

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "eventbridge_rules" in results
        rules = results["eventbridge_rules"]
        assert len(rules) == 1
        assert rules[0]["name"] == "test-rule"
        assert rules[0]["type"] == "eventbridge_rule"
        assert rules[0]["state"] == "ENABLED"
        assert rules[0]["schedule"] == "rate(1 hour)"

    @mock_aws
    def test_scan_eventbridge_no_rules(self, aws_session):
        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "eventbridge_rules" not in results


class TestStepFunctionsScanning:
    @mock_aws
    def test_scan_step_functions(self, aws_session):
        iam = aws_session.client("iam", region_name="us-east-1")
        role = iam.create_role(
            RoleName="sfn-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/",
        )
        sfn = aws_session.client("stepfunctions", region_name="us-east-1")
        sfn.create_state_machine(
            name="test-machine",
            definition='{"StartAt":"S","States":{"S":{"Type":"Pass","End":true}}}',
            roleArn=role["Role"]["Arn"],
        )

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "step_functions" in results
        machines = results["step_functions"]
        assert len(machines) == 1
        assert machines[0]["name"] == "test-machine"
        assert machines[0]["type"] == "step_function"

    @mock_aws
    def test_scan_step_functions_none(self, aws_session):
        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "step_functions" not in results


class TestKinesisScanning:
    @mock_aws
    def test_scan_kinesis_streams(self, aws_session):
        kinesis = aws_session.client("kinesis", region_name="us-east-1")
        kinesis.create_stream(StreamName="test-stream", ShardCount=1)

        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "kinesis_streams" in results
        streams = results["kinesis_streams"]
        assert len(streams) == 1
        assert streams[0]["name"] == "test-stream"
        assert streams[0]["type"] == "kinesis_stream"

    @mock_aws
    def test_scan_kinesis_no_streams(self, aws_session):
        scanner = MessagingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "kinesis_streams" not in results
