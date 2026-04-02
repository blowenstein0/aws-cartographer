"""Tests for NetworkingScanner using moto AWS mocks."""

import boto3
import pytest
from moto import mock_aws

from cartographer.scanners.networking import NetworkingScanner


@pytest.fixture
def aws_session():
    return boto3.Session(region_name="us-east-1")


class TestVPCScanning:
    @mock_aws
    def test_scan_vpcs(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": "test-vpc"}])

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "vpcs" in results
        # Find our named VPC (default VPC may also exist)
        named_vpcs = [v for v in results["vpcs"] if v["name"] == "test-vpc"]
        assert len(named_vpcs) == 1
        vpc_data = named_vpcs[0]
        assert vpc_data["cidr"] == "10.0.0.0/16"
        assert vpc_data["type"] == "vpc"
        assert "flow_logs_enabled" in vpc_data
        assert "is_default" in vpc_data

    @mock_aws
    def test_scan_vpcs_flow_logs_field(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        for v in results["vpcs"]:
            assert isinstance(v["flow_logs_enabled"], bool)


class TestSubnetScanning:
    @mock_aws
    def test_scan_subnets(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a")
        subnet_id = subnet["Subnet"]["SubnetId"]

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "subnets" in results
        our_subnet = [s for s in results["subnets"] if s["id"] == subnet_id]
        assert len(our_subnet) == 1
        s = our_subnet[0]
        assert s["vpc_id"] == vpc_id
        assert s["cidr"] == "10.0.1.0/24"
        assert s["az"] == "us-east-1a"
        assert s["type"] == "subnet"


class TestELBScanning:
    @mock_aws
    def test_scan_load_balancers(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        subnet1 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a")
        subnet2 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.2.0/24", AvailabilityZone="us-east-1b")

        elbv2 = aws_session.client("elbv2", region_name="us-east-1")
        lb = elbv2.create_load_balancer(
            Name="test-alb",
            Subnets=[subnet1["Subnet"]["SubnetId"], subnet2["Subnet"]["SubnetId"]],
            Type="application",
            Scheme="internet-facing",
        )

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "load_balancers" in results
        lbs = results["load_balancers"]
        assert len(lbs) == 1
        alb = lbs[0]
        assert alb["name"] == "test-alb"
        assert alb["type"] == "load_balancer"
        assert alb["scheme"] == "internet-facing"
        assert alb["lb_type"] == "application"
        assert "arn" in alb
        assert "dns_name" in alb

    @mock_aws
    def test_scan_no_load_balancers(self, aws_session):
        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "load_balancers" not in results


class TestNATGatewayScanning:
    @mock_aws
    def test_scan_nat_gateways(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24")
        eip = ec2.allocate_address(Domain="vpc")

        ec2.create_nat_gateway(
            SubnetId=subnet["Subnet"]["SubnetId"],
            AllocationId=eip["AllocationId"],
            TagSpecifications=[{
                "ResourceType": "natgateway",
                "Tags": [{"Key": "Name", "Value": "test-nat"}],
            }],
        )

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "nat_gateways" in results
        nats = results["nat_gateways"]
        assert len(nats) == 1
        assert nats[0]["name"] == "test-nat"
        assert nats[0]["type"] == "nat_gateway"
        assert nats[0]["vpc_id"] == vpc_id

    @mock_aws
    def test_scan_no_nat_gateways(self, aws_session):
        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "nat_gateways" not in results


class TestAPIGatewayScanning:
    @mock_aws
    def test_scan_api_gateways(self, aws_session):
        apigw = aws_session.client("apigateway", region_name="us-east-1")
        apigw.create_rest_api(name="test-api", description="Test API")

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "api_gateways" in results
        apis = results["api_gateways"]
        assert len(apis) == 1
        assert apis[0]["name"] == "test-api"
        assert apis[0]["type"] == "api_gateway"

    @mock_aws
    def test_scan_no_api_gateways(self, aws_session):
        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()
        assert "api_gateways" not in results


class TestRoute53Scanning:
    @mock_aws
    def test_scan_route53_hosted_zones(self, aws_session):
        r53 = aws_session.client("route53", region_name="us-east-1")
        r53.create_hosted_zone(
            Name="example.com",
            CallerReference="unique-ref",
        )

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "route53_hosted_zones" in results
        zones = results["route53_hosted_zones"]
        assert len(zones) == 1
        assert zones[0]["name"] == "example.com."
        assert zones[0]["type"] == "route53_hosted_zone"

        assert "route53_records" in results
        assert len(results["route53_records"]) > 0

    @mock_aws
    def test_scan_route53_only_in_us_east_1(self, aws_session):
        """Route53 is global, only scanned in us-east-1."""
        scanner = NetworkingScanner(aws_session, "eu-west-1")
        results = scanner.scan()
        assert "route53_hosted_zones" not in results


class TestTargetGroupScanning:
    @mock_aws
    def test_scan_target_groups(self, aws_session):
        ec2 = aws_session.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]

        elbv2 = aws_session.client("elbv2", region_name="us-east-1")
        elbv2.create_target_group(
            Name="test-tg",
            Protocol="HTTP",
            Port=80,
            VpcId=vpc_id,
            TargetType="instance",
        )

        scanner = NetworkingScanner(aws_session, "us-east-1")
        results = scanner.scan()

        assert "target_groups" in results
        tgs = results["target_groups"]
        assert len(tgs) == 1
        assert tgs[0]["name"] == "test-tg"
        assert tgs[0]["protocol"] == "HTTP"
        assert tgs[0]["port"] == 80
