"""Tests for ComputeScanner using moto AWS mocks."""

import boto3
import pytest
from moto import mock_aws

from cartographer.scanners.compute import ComputeScanner


@pytest.fixture
def aws_session():
    """Create a boto3 session for mocked AWS."""
    return boto3.Session(region_name="us-east-1")


class TestEC2Scanning:
    @mock_aws
    def test_scan_ec2_instances(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        # Create a VPC and subnet first
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24")
        subnet_id = subnet["Subnet"]["SubnetId"]
        sg = ec2.create_security_group(GroupName="test-sg", Description="test", VpcId=vpc_id)
        sg_id = sg["GroupId"]

        ec2.run_instances(
            ImageId="ami-12345678",
            MinCount=1,
            MaxCount=1,
            InstanceType="t3.micro",
            SubnetId=subnet_id,
            SecurityGroupIds=[sg_id],
            TagSpecifications=[{
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": "test-instance"}],
            }],
        )

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "ec2_instances" in results
        instances = results["ec2_instances"]
        assert len(instances) == 1
        inst = instances[0]
        assert inst["name"] == "test-instance"
        assert inst["type"] == "ec2_instance"
        assert inst["instance_type"] == "t3.micro"
        assert inst["state"] == "running"
        assert inst["vpc_id"] == vpc_id
        assert inst["subnet_id"] == subnet_id
        assert sg_id in inst["security_groups"]
        assert inst["region"] == "us-east-1"
        assert "tags" in inst

    @mock_aws
    def test_scan_ec2_no_instances(self, aws_session):
        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "ec2_instances" not in results

    @mock_aws
    def test_scan_ec2_instance_without_name_tag(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro")

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert results["ec2_instances"][0]["name"] == ""

    @mock_aws
    def test_scan_multiple_ec2_instances(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        ec2.run_instances(ImageId="ami-12345678", MinCount=3, MaxCount=3, InstanceType="m5.large")

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["ec2_instances"]) == 3


class TestLambdaScanning:
    @mock_aws
    def test_scan_lambda_functions(self, aws_session):
        lam = aws_session.client("lambda", region_name="us-east-1")
        iam = aws_session.client("iam", region_name="us-east-1")

        # Create a role for the Lambda
        role = iam.create_role(
            RoleName="lambda-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/",
        )
        role_arn = role["Role"]["Arn"]

        lam.create_function(
            FunctionName="my-function",
            Runtime="python3.12",
            Role=role_arn,
            Handler="handler.handler",
            Code={"ZipFile": b"fake"},
            MemorySize=256,
            Timeout=30,
        )

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "lambda_functions" in results
        fns = results["lambda_functions"]
        assert len(fns) == 1
        fn = fns[0]
        assert fn["name"] == "my-function"
        assert fn["runtime"] == "python3.12"
        assert fn["memory"] == 256
        assert fn["timeout"] == 30
        assert fn["role"] == role_arn
        assert fn["type"] == "lambda_function"
        assert "arn" in fn

    @mock_aws
    def test_scan_lambda_no_functions(self, aws_session):
        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "lambda_functions" not in results

    @mock_aws
    def test_scan_multiple_lambda_functions(self, aws_session):
        lam = aws_session.client("lambda", region_name="us-east-1")
        iam = aws_session.client("iam", region_name="us-east-1")
        role = iam.create_role(
            RoleName="lambda-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/",
        )
        role_arn = role["Role"]["Arn"]

        for i in range(5):
            lam.create_function(
                FunctionName=f"fn-{i}",
                Runtime="python3.12",
                Role=role_arn,
                Handler="handler.handler",
                Code={"ZipFile": b"fake"},
            )

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert len(results["lambda_functions"]) == 5


class TestECSScanning:
    @mock_aws
    def test_scan_ecs_clusters(self, aws_session):
        ecs = aws_session.client("ecs", region_name="us-east-1")
        ecs.create_cluster(clusterName="test-cluster")

        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "ecs_clusters" in results
        clusters = results["ecs_clusters"]
        assert len(clusters) == 1
        assert clusters[0]["name"] == "test-cluster"
        assert clusters[0]["type"] == "ecs_cluster"

    @mock_aws
    def test_scan_ecs_no_clusters(self, aws_session):
        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "ecs_clusters" not in results


class TestEKSScanning:
    @mock_aws
    def test_scan_eks_no_clusters(self, aws_session):
        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "eks_clusters" not in results


class TestBatchScanning:
    @mock_aws
    def test_scan_batch_no_environments(self, aws_session):
        scanner = ComputeScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "batch_compute_environments" not in results
