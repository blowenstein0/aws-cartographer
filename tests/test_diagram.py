"""Tests for DiagramGenerator class."""

import sys
from unittest.mock import MagicMock, patch, call
import pytest


# Mock the entire diagrams library before importing diagram module
mock_diagrams = MagicMock()
sys.modules["diagrams"] = mock_diagrams
sys.modules["diagrams.aws"] = MagicMock()
sys.modules["diagrams.aws.compute"] = MagicMock()
sys.modules["diagrams.aws.database"] = MagicMock()
sys.modules["diagrams.aws.network"] = MagicMock()
sys.modules["diagrams.aws.storage"] = MagicMock()
sys.modules["diagrams.aws.integration"] = MagicMock()
sys.modules["diagrams.aws.analytics"] = MagicMock()
sys.modules["diagrams.aws.security"] = MagicMock()
sys.modules["diagrams.aws.management"] = MagicMock()

from cartographer.diagram import DiagramGenerator


@pytest.fixture
def gen():
    """Basic DiagramGenerator with empty inventory."""
    return DiagramGenerator({"services": {}, "relationships": []})


class TestBuildVpcMap:
    def test_returns_vpc_name_mapping(self):
        inv = {"services": {"vpcs": [
            {"id": "vpc-111", "name": "prod-vpc"},
            {"id": "vpc-222", "name": "staging-vpc"},
        ]}, "relationships": []}
        g = DiagramGenerator(inv)
        result = g._build_vpc_map()
        assert result == {"vpc-111": "prod-vpc", "vpc-222": "staging-vpc"}

    def test_default_vpc_label(self):
        inv = {"services": {"vpcs": [
            {"id": "vpc-abc", "is_default": True},
        ]}, "relationships": []}
        g = DiagramGenerator(inv)
        result = g._build_vpc_map()
        assert result == {"vpc-abc": "Default VPC (vpc-abc)"}

    def test_non_default_unnamed_uses_id(self):
        inv = {"services": {"vpcs": [
            {"id": "vpc-xyz"},
        ]}, "relationships": []}
        g = DiagramGenerator(inv)
        result = g._build_vpc_map()
        assert result == {"vpc-xyz": "vpc-xyz"}

    def test_empty_vpcs(self, gen):
        assert gen._build_vpc_map() == {}


class TestGetResourceVpc:
    def test_direct_vpc_id(self, gen):
        assert gen._get_resource_vpc({"vpc_id": "vpc-111"}) == "vpc-111"

    def test_vpc_config(self, gen):
        r = {"vpc_config": {"VpcId": "vpc-222"}}
        assert gen._get_resource_vpc(r) == "vpc-222"

    def test_returns_none_when_absent(self, gen):
        assert gen._get_resource_vpc({}) is None
        assert gen._get_resource_vpc({"vpc_config": {}}) is None


class TestRegisterNode:
    def test_registers_by_id(self, gen):
        nodes = {}
        node = MagicMock()
        gen._register_node(nodes, {"id": "i-123"}, node)
        assert nodes["i-123"] is node

    def test_registers_by_arn(self, gen):
        nodes = {}
        node = MagicMock()
        gen._register_node(nodes, {"arn": "arn:aws:ec2:us-east-1:111:instance/i-1"}, node)
        assert nodes["arn:aws:ec2:us-east-1:111:instance/i-1"] is node

    def test_s3_arn_form(self, gen):
        nodes = {}
        node = MagicMock()
        gen._register_node(nodes, {"id": "my-bucket", "type": "s3_bucket"}, node)
        assert nodes["my-bucket"] is node
        assert nodes["arn:aws:s3:::my-bucket"] is node

    def test_cloudfront_domain_name(self, gen):
        nodes = {}
        node = MagicMock()
        gen._register_node(nodes, {"id": "E123", "domain_name": "d111.cloudfront.net"}, node)
        assert nodes["d111.cloudfront.net"] is node
        assert nodes["d111.cloudfront.net."] is node

    def test_trailing_dot(self, gen):
        nodes = {}
        node = MagicMock()
        gen._register_node(nodes, {"domain_name": "example.com"}, node)
        assert nodes["example.com."] is node


class TestResolveNode:
    def test_direct_match(self, gen):
        node = MagicMock()
        nodes = {"i-123": node}
        assert gen._resolve_node(nodes, "i-123") is node

    def test_s3_domain_origin(self, gen):
        node = MagicMock()
        nodes = {"arn:aws:s3:::my-bucket": node}
        assert gen._resolve_node(nodes, "my-bucket.s3.us-east-1.amazonaws.com") is node

    def test_s3_domain_origin_by_id(self, gen):
        node = MagicMock()
        nodes = {"my-bucket": node}
        assert gen._resolve_node(nodes, "my-bucket.s3.us-east-1.amazonaws.com") is node

    def test_arn_wildcard_suffix(self, gen):
        node = MagicMock()
        nodes = {"arn:aws:s3:::my-bucket": node}
        assert gen._resolve_node(nodes, "arn:aws:s3:::my-bucket/*") is node

    def test_returns_none_for_unknown(self, gen):
        assert gen._resolve_node({}, "nonexistent") is None

    def test_returns_none_for_none(self, gen):
        assert gen._resolve_node({}, None) is None


class TestTruncate:
    def test_short_text_unchanged(self, gen):
        assert gen._truncate("hello", 30) == "hello"

    def test_exact_length_unchanged(self, gen):
        assert gen._truncate("abc", 3) == "abc"

    def test_long_text_truncated(self, gen):
        result = gen._truncate("a" * 40, 30)
        assert len(result) == 30
        assert result.endswith("...")


class TestRenderService:
    def test_unknown_service_type_skipped(self, gen):
        nodes = {}
        gen._render_service(nodes, "unknown_service", [{"id": "x"}])
        assert len(nodes) == 0
