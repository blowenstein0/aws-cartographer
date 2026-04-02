"""Tests for StorageScanner using moto AWS mocks."""

import boto3
import json
import pytest
from moto import mock_aws

from cartographer.scanners.storage import StorageScanner


@pytest.fixture
def aws_session():
    return boto3.Session(region_name="us-east-1")


class TestS3Scanning:
    @mock_aws
    def test_scan_s3_buckets(self, aws_session):
        s3 = aws_session.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="test-bucket")

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "s3_buckets" in results
        buckets = results["s3_buckets"]
        assert len(buckets) == 1
        b = buckets[0]
        assert b["id"] == "test-bucket"
        assert b["name"] == "test-bucket"
        assert b["arn"] == "arn:aws:s3:::test-bucket"
        assert b["type"] == "s3_bucket"
        assert "versioning" in b
        assert "encryption" in b
        assert "public_access_blocked" in b
        assert "logging_enabled" in b
        assert "lifecycle_rules_count" in b

    @mock_aws
    def test_scan_s3_with_versioning(self, aws_session):
        s3 = aws_session.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="versioned-bucket")
        s3.put_bucket_versioning(
            Bucket="versioned-bucket",
            VersioningConfiguration={"Status": "Enabled"},
        )

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert results["s3_buckets"][0]["versioning"] == "Enabled"

    @mock_aws
    def test_scan_s3_not_in_us_east_1(self, aws_session):
        """S3 is global, should only scan in us-east-1."""
        scanner = StorageScanner(aws_session, "eu-west-1")
        results = scanner.scan()
        assert "s3_buckets" not in results

    @mock_aws
    def test_scan_s3_no_buckets(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "s3_buckets" not in results

    @mock_aws
    def test_scan_multiple_s3_buckets(self, aws_session):
        s3 = aws_session.client("s3", region_name="us-east-1")
        for i in range(5):
            s3.create_bucket(Bucket=f"bucket-{i}")

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["s3_buckets"]) == 5


class TestDynamoDBScanning:
    @mock_aws
    def test_scan_dynamodb_tables(self, aws_session):
        ddb = aws_session.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName="test-table",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "dynamodb_tables" in results
        tables = results["dynamodb_tables"]
        assert len(tables) == 1
        t = tables[0]
        assert t["name"] == "test-table"
        assert t["type"] == "dynamodb_table"
        assert "arn" in t
        assert "pitr_enabled" in t
        assert "billing_mode" in t

    @mock_aws
    def test_scan_dynamodb_no_tables(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "dynamodb_tables" not in results


class TestRDSScanning:
    @mock_aws
    def test_scan_rds_instances(self, aws_session):
        rds = aws_session.client("rds", region_name="us-east-1")
        rds.create_db_instance(
            DBInstanceIdentifier="test-db",
            DBInstanceClass="db.t3.micro",
            Engine="mysql",
            MasterUsername="admin",
            MasterUserPassword="password123",
            AllocatedStorage=20,
        )

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "rds_instances" in results
        instances = results["rds_instances"]
        assert len(instances) == 1
        db = instances[0]
        assert db["name"] == "test-db"
        assert db["engine"] == "mysql"
        assert db["type"] == "rds_instance"
        assert "encrypted" in db
        assert "multi_az" in db
        assert "publicly_accessible" in db
        assert "deletion_protection" in db
        assert "backup_retention_period" in db
        assert "auto_minor_version_upgrade" in db

    @mock_aws
    def test_scan_rds_no_instances(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "rds_instances" not in results

    @mock_aws
    def test_scan_rds_multiple_instances(self, aws_session):
        rds = aws_session.client("rds", region_name="us-east-1")
        for i in range(3):
            rds.create_db_instance(
                DBInstanceIdentifier=f"db-{i}",
                DBInstanceClass="db.t3.micro",
                Engine="postgres",
                MasterUsername="admin",
                MasterUserPassword="password123",
                AllocatedStorage=20,
            )

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["rds_instances"]) == 3


class TestElastiCacheScanning:
    @mock_aws
    def test_scan_elasticache_no_clusters(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "elasticache_clusters" not in results


class TestEFSScanning:
    @mock_aws
    def test_scan_efs_file_systems(self, aws_session):
        efs = aws_session.client("efs", region_name="us-east-1")
        efs.create_file_system(
            CreationToken="test-fs",
            Tags=[{"Key": "Name", "Value": "test-filesystem"}],
        )

        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "efs_file_systems" in results
        fs_list = results["efs_file_systems"]
        assert len(fs_list) == 1
        assert fs_list[0]["name"] == "test-filesystem"
        assert fs_list[0]["type"] == "efs_file_system"

    @mock_aws
    def test_scan_efs_no_file_systems(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "efs_file_systems" not in results


class TestRedshiftScanning:
    @mock_aws
    def test_scan_redshift_no_clusters(self, aws_session):
        scanner = StorageScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "redshift_clusters" not in results
