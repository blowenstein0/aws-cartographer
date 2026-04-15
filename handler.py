"""Lambda handler for scheduled Cartographer scans."""

import json
import os
import tempfile
from datetime import datetime

import boto3

from cartographer.scanner import Scanner
from cartographer.report import ReportGenerator


def lambda_handler(event, context):
    """Run a scan and upload results to S3."""
    role_arn = os.environ.get("TARGET_ROLE_ARN", "")
    bucket = os.environ["RESULTS_BUCKET"]
    topic_arn = os.environ.get("NOTIFICATION_TOPIC_ARN")

    if not role_arn:
        return {"statusCode": 400, "body": "TARGET_ROLE_ARN not configured"}

    scanner = Scanner(role_arn=role_arn, session_name="cartographer-scheduled")
    scanner.assume_role()
    regions = scanner.discover_regions()
    inventory = scanner.scan_all(regions)

    # Generate report
    with tempfile.TemporaryDirectory() as tmpdir:
        inventory_path = os.path.join(tmpdir, "inventory.json")
        report_path = os.path.join(tmpdir, "report.md")

        with open(inventory_path, "w") as f:
            json.dump(inventory, f, indent=2, default=str)

        report_gen = ReportGenerator(inventory)
        report_gen.generate(report_path)

        # Upload to S3
        s3 = boto3.client("s3")
        timestamp = datetime.utcnow().strftime("%Y-%m-%d_%H-%M-%S")
        prefix = f"scans/{timestamp}"

        s3.upload_file(inventory_path, bucket, f"{prefix}/inventory.json")
        s3.upload_file(report_path, bucket, f"{prefix}/report.md")

    # Notify
    resource_count = sum(len(r) for r in inventory.get("services", {}).values())
    if topic_arn:
        sns = boto3.client("sns")
        sns.publish(
            TopicArn=topic_arn,
            Subject=f"Cartographer Scan Complete - {resource_count} resources",
            Message=(
                f"AWS Cartographer scan completed.\n\n"
                f"Account: {inventory.get('account_id')}\n"
                f"Regions: {', '.join(regions)}\n"
                f"Resources found: {resource_count}\n"
                f"Results: s3://{bucket}/{prefix}/\n"
            ),
        )

    return {
        "statusCode": 200,
        "body": json.dumps({
            "account_id": inventory.get("account_id"),
            "resource_count": resource_count,
            "s3_prefix": f"s3://{bucket}/{prefix}/",
        }),
    }
