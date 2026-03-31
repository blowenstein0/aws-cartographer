"""CDK Stack for scheduled AWS Cartographer scanning."""

from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
    aws_sns as sns,
    aws_sns_subscriptions as subs,
)
from constructs import Construct


class CartographerStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        target_role_arn = self.node.try_get_context("target_role_arn")
        scan_schedule = self.node.try_get_context("scan_schedule") or "rate(7 days)"
        notification_email = self.node.try_get_context("notification_email")

        # S3 bucket for scan results
        results_bucket = s3.Bucket(
            self,
            "ResultsBucket",
            bucket_name=f"cartographer-results-{self.account}",
            removal_policy=RemovalPolicy.RETAIN,
            encryption=s3.BucketEncryption.S3_MANAGED,
            lifecycle_rules=[
                s3.LifecycleRule(
                    expiration=Duration.days(365),
                    transitions=[
                        s3.Transition(
                            storage_class=s3.StorageClass.INFREQUENT_ACCESS,
                            transition_after=Duration.days(90),
                        ),
                    ],
                ),
            ],
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            versioned=True,
        )

        # SNS topic for scan notifications
        notification_topic = sns.Topic(
            self,
            "ScanNotificationTopic",
            display_name="Cartographer Scan Notifications",
        )

        if notification_email:
            notification_topic.add_subscription(
                subs.EmailSubscription(notification_email)
            )

        # Lambda function for scanning
        scan_function = lambda_.Function(
            self,
            "ScanFunction",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../", exclude=[
                "infra/*",
                "tests/*",
                "output/*",
                ".git/*",
                "*.egg-info/*",
                "__pycache__/*",
                ".venv/*",
                "venv/*",
                "cdk.out/*",
            ]),
            timeout=Duration.minutes(15),
            memory_size=1024,
            environment={
                "TARGET_ROLE_ARN": target_role_arn or "",
                "RESULTS_BUCKET": results_bucket.bucket_name,
                "NOTIFICATION_TOPIC_ARN": notification_topic.topic_arn,
            },
            log_retention=logs.RetentionDays.ONE_MONTH,
        )

        # Grant Lambda permissions
        results_bucket.grant_read_write(scan_function)
        notification_topic.grant_publish(scan_function)

        # Allow Lambda to assume the target scanning role
        scan_function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["sts:AssumeRole"],
                resources=[target_role_arn] if target_role_arn else ["*"],
            )
        )

        # EventBridge schedule
        rule = events.Rule(
            self,
            "ScanScheduleRule",
            schedule=events.Schedule.expression(scan_schedule),
            description="Triggers Cartographer scan on schedule",
        )
        rule.add_target(targets.LambdaFunction(scan_function))
