"""Tests for SecurityScanner using moto AWS mocks."""

import json
import boto3
import pytest
from moto import mock_aws

from cartographer.scanners.security import SecurityScanner


@pytest.fixture
def aws_session():
    return boto3.Session(region_name="us-east-1")


class TestIAMRoleScanning:
    @mock_aws
    def test_scan_iam_roles(self, aws_session):
        iam = aws_session.client("iam", region_name="us-east-1")
        trust_doc = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        })
        iam.create_role(
            RoleName="test-role",
            AssumeRolePolicyDocument=trust_doc,
            Path="/",
        )

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "iam_roles" in results
        roles = results["iam_roles"]
        assert any(r["name"] == "test-role" for r in roles)
        role = next(r for r in roles if r["name"] == "test-role")
        assert role["type"] == "iam_role"
        assert role["region"] == "global"
        assert "lambda.amazonaws.com" in role["trust_policy_principals"]
        assert "allowed_actions" in role
        assert "allowed_resources" in role

    @mock_aws
    def test_scan_iam_roles_with_inline_policy(self, aws_session):
        iam = aws_session.client("iam", region_name="us-east-1")
        iam.create_role(
            RoleName="policy-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/",
        )
        iam.put_role_policy(
            RoleName="policy-role",
            PolicyName="inline-policy",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "arn:aws:s3:::my-bucket/*",
                }],
            }),
        )

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        role = next(r for r in results["iam_roles"] if r["name"] == "policy-role")
        assert "s3:GetObject" in role["allowed_actions"]
        assert "s3:PutObject" in role["allowed_actions"]
        assert "arn:aws:s3:::my-bucket/*" in role["allowed_resources"]

    @mock_aws
    def test_scan_iam_roles_with_managed_policy(self, aws_session):
        iam = aws_session.client("iam", region_name="us-east-1")
        policy = iam.create_policy(
            PolicyName="test-managed-policy",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "dynamodb:*",
                    "Resource": "*",
                }],
            }),
        )
        iam.create_role(
            RoleName="managed-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/",
        )
        iam.attach_role_policy(RoleName="managed-role", PolicyArn=policy["Policy"]["Arn"])

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        role = next(r for r in results["iam_roles"] if r["name"] == "managed-role")
        assert "dynamodb:*" in role["allowed_actions"]
        assert "*" in role["allowed_resources"]
        assert "test-managed-policy" in role["attached_policies"]

    @mock_aws
    def test_scan_iam_skips_service_linked_roles(self, aws_session):
        """Service-linked roles under /aws-service-role/ should be skipped."""
        iam = aws_session.client("iam", region_name="us-east-1")
        iam.create_role(
            RoleName="AWSServiceRoleForElasticLoadBalancing",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
            Path="/aws-service-role/elasticloadbalancing.amazonaws.com/",
        )

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        if "iam_roles" in results:
            names = [r["name"] for r in results["iam_roles"]]
            assert "AWSServiceRoleForElasticLoadBalancing" not in names

    @mock_aws
    def test_scan_iam_only_in_us_east_1(self, aws_session):
        """IAM is global, should only be scanned from us-east-1."""
        scanner = SecurityScanner(aws_session, "eu-west-1")
        results = scanner.scan()
        assert "iam_roles" not in results


class TestSecurityGroupScanning:
    @mock_aws
    def test_scan_security_groups(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        sg = ec2.create_security_group(
            GroupName="test-sg",
            Description="Test security group",
            VpcId=vpc_id,
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "security_groups" in results
        our_sg = next(sg for sg in results["security_groups"] if sg["id"] == sg_id)
        assert our_sg["name"] == "test-sg"
        assert our_sg["type"] == "security_group"
        assert our_sg["vpc_id"] == vpc_id
        assert isinstance(our_sg["inbound_rules"], list)
        assert len(our_sg["inbound_rules"]) > 0
        rule = our_sg["inbound_rules"][0]
        assert rule["protocol"] == "tcp"
        assert rule["from_port"] == 443
        assert rule["to_port"] == 443
        assert "0.0.0.0/0" in rule["cidr_blocks"]

    @mock_aws
    def test_scan_security_group_with_sg_reference(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        sg_source = ec2.create_security_group(GroupName="source-sg", Description="Source", VpcId=vpc_id)
        sg_dest = ec2.create_security_group(GroupName="dest-sg", Description="Dest", VpcId=vpc_id)

        ec2.authorize_security_group_ingress(
            GroupId=sg_dest["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "UserIdGroupPairs": [{"GroupId": sg_source["GroupId"]}],
            }],
        )

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        dest_sg = next(sg for sg in results["security_groups"] if sg["id"] == sg_dest["GroupId"])
        rule = dest_sg["inbound_rules"][0]
        assert sg_source["GroupId"] in rule["source_sg_ids"]


class TestKMSScanning:
    @mock_aws
    def test_scan_kms_keys(self, aws_session):
        kms = aws_session.client("kms", region_name="us-east-1")
        key = kms.create_key(Description="Test key")
        key_id = key["KeyMetadata"]["KeyId"]
        kms.create_alias(AliasName="alias/test-key", TargetKeyId=key_id)

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "kms_keys" in results
        keys = results["kms_keys"]
        assert any(k["id"] == key_id for k in keys)


class TestSecretsManagerScanning:
    @mock_aws
    def test_scan_secrets(self, aws_session):
        sm = aws_session.client("secretsmanager", region_name="us-east-1")
        sm.create_secret(Name="test-secret", SecretString="s3cret")

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "secrets" in results
        secrets = results["secrets"]
        assert len(secrets) == 1
        assert secrets[0]["name"] == "test-secret"
        assert secrets[0]["type"] == "secret"
        assert "rotation_enabled" in secrets[0]

    @mock_aws
    def test_scan_no_secrets(self, aws_session):
        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "secrets" not in results


class TestACMScanning:
    @mock_aws
    def test_scan_acm_certificates(self, aws_session):
        acm = aws_session.client("acm", region_name="us-east-1")
        acm.request_certificate(DomainName="example.com")

        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "acm_certificates" in results
        certs = results["acm_certificates"]
        assert len(certs) == 1
        assert certs[0]["domain"] == "example.com"
        assert certs[0]["type"] == "acm_certificate"

    @mock_aws
    def test_scan_no_acm_certs(self, aws_session):
        scanner = SecurityScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "acm_certificates" not in results


class TestWAFScanning:
    @mock_aws
    def test_scan_waf_only_in_us_east_1(self, aws_session):
        scanner = SecurityScanner(aws_session, "eu-west-1")
        results = scanner.scan()
        assert "waf_web_acls" not in results
