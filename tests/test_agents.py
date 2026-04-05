"""Tests for cartographer.agents — detect_patterns, summarize_inventory, JSON parsing."""

import json
from unittest.mock import MagicMock, patch

import pytest

from cartographer.agents import (
    BedrockAgent,
    GeneratorAgent,
    JudgeAgent,
    PlannerAgent,
    detect_patterns,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _empty_inventory():
    return {"services": {}, "relationships": []}


def _make_inventory(services=None, relationships=None, **kwargs):
    inv = {"services": services or {}, "relationships": relationships or []}
    inv.update(kwargs)
    return inv


def _mock_bedrock_agent():
    agent = MagicMock(spec=BedrockAgent)
    return agent


# ---------------------------------------------------------------------------
# detect_patterns tests
# ---------------------------------------------------------------------------

class TestDetectPatterns:
    """Tests for the detect_patterns function."""

    def test_empty_inventory_no_patterns(self):
        result = detect_patterns(_empty_inventory())
        assert result["stacks"] == {}
        assert result["patterns"] == []
        assert result["vpc_membership"] == {}
        assert result["static_sites"] == []
        # General hints always present
        assert len(result["hints"]) > 0

    def test_hints_always_include_general_layout_rules(self):
        result = detect_patterns(_empty_inventory())
        hints_text = " ".join(result["hints"])
        assert "top-to-bottom" in hints_text
        assert "VPC" in hints_text
        assert "Every edge" in hints_text

    def test_cloudformation_stack_grouping(self):
        inv = _make_inventory(services={
            "lambda_functions": [
                {"id": "fn1", "name": "MyApp-Handler", "tags": {"aws:cloudformation:stack-name": "MyAppStack"}},
                {"id": "fn2", "name": "MyApp-Worker", "tags": {"aws:cloudformation:stack-name": "MyAppStack"}},
            ],
            "s3_buckets": [
                {"id": "bucket1", "name": "other-bucket", "tags": {}},
            ],
        })
        result = detect_patterns(inv)
        assert "MyAppStack" in result["stacks"]
        assert "lambda_functions" in result["stacks"]["MyAppStack"]
        assert len(result["stacks"]["MyAppStack"]["lambda_functions"]) == 2
        assert any("MyAppStack" in p for p in result["patterns"])

    def test_vpc_membership_ec2(self):
        inv = _make_inventory(services={
            "vpcs": [{"id": "vpc-123", "name": "ProdVPC"}],
            "ec2_instances": [
                {"id": "i-abc", "name": "web-server", "vpc_id": "vpc-123"},
            ],
        })
        result = detect_patterns(inv)
        assert "vpc-123" in result["vpc_membership"]
        assert result["vpc_membership"]["vpc-123"]["name"] == "ProdVPC"
        assert "web-server" in result["vpc_membership"]["vpc-123"]["resources"]["ec2_instances"]

    def test_vpc_membership_lambda_vpc_config(self):
        inv = _make_inventory(services={
            "vpcs": [{"id": "vpc-456", "name": "DevVPC"}],
            "lambda_functions": [
                {"id": "fn1", "name": "vpc-lambda", "vpc_config": {"VpcId": "vpc-456"}},
            ],
        })
        result = detect_patterns(inv)
        assert "vpc-456" in result["vpc_membership"]
        assert "vpc-lambda" in result["vpc_membership"]["vpc-456"]["resources"]["lambda_functions"]

    def test_vpc_membership_rds(self):
        inv = _make_inventory(services={
            "vpcs": [{"id": "vpc-789", "name": "DataVPC"}],
            "rds_instances": [
                {"id": "db1", "name": "mydb", "vpc_id": "vpc-789"},
            ],
        })
        result = detect_patterns(inv)
        assert "vpc-789" in result["vpc_membership"]
        assert "mydb" in result["vpc_membership"]["vpc-789"]["resources"]["rds_instances"]

    def test_static_site_pattern(self):
        inv = _make_inventory(
            services={
                "route53_hosted_zones": [{"id": "zone1", "name": "example.com"}],
                "cloudfront_distributions": [
                    {"id": "CF123", "domain_name": "d1234.cloudfront.net"},
                ],
                "s3_buckets": [
                    {"id": "my-site-bucket", "name": "my-site-bucket"},
                ],
            },
            relationships=[
                {"source": "CF123", "target": "my-site-bucket.s3.amazonaws.com", "type": "origin"},
                {"source": "example.com", "target": "d1234.cloudfront.net.", "type": "resolves_to"},
            ],
        )
        result = detect_patterns(inv)
        assert len(result["static_sites"]) == 1
        site = result["static_sites"][0]
        assert "example.com" in site["domains"]
        assert site["cloudfront_id"] == "CF123"
        assert site["s3_bucket"] == "my-site-bucket"
        assert any("Static site" in p for p in result["patterns"])

    def test_cdk_infra_lambda_detection(self):
        inv = _make_inventory(services={
            "lambda_functions": [
                {"id": "fn1", "name": "CustomS3AutoDeleteObjects-abc123"},
                {"id": "fn2", "name": "CustomCDKBucketDeployment-xyz"},
                {"id": "fn3", "name": "MyApp-ApiHandler"},
            ],
        })
        result = detect_patterns(inv)
        assert any("infrastructure Lambda" in p for p in result["patterns"])
        assert any("Infra Lambdas (2)" in h for h in result["hints"])

    def test_app_lambda_separation(self):
        inv = _make_inventory(services={
            "lambda_functions": [
                {"id": "fn1", "name": "CustomS3AutoDeleteObjects-abc"},
                {"id": "fn2", "name": "MyApp-Handler"},
                {"id": "fn3", "name": "MyApp-Worker"},
            ],
        })
        result = detect_patterns(inv)
        # Hints should mention the app lambdas by name
        hints_text = " ".join(result["hints"])
        assert "MyApp-Handler" in hints_text
        assert "MyApp-Worker" in hints_text

    def test_dynamodb_prefix_grouping(self):
        inv = _make_inventory(services={
            "dynamodb_tables": [
                {"id": "t1", "name": "UserService-Users"},
                {"id": "t2", "name": "UserService-Sessions"},
                {"id": "t3", "name": "OtherTable"},
            ],
        })
        result = detect_patterns(inv)
        hints_text = " ".join(result["hints"])
        assert "UserService" in hints_text
        assert "UserService-Users" in hints_text
        assert "UserService-Sessions" in hints_text

    def test_api_gateway_lambda_pattern(self):
        inv = _make_inventory(services={
            "api_gateways": [{"id": "api1", "name": "MyAPI"}],
            "lambda_functions": [
                {"id": "fn1", "name": "MyApp-Handler"},
            ],
        })
        result = detect_patterns(inv)
        assert any("API Gateway" in p for p in result["patterns"])

    def test_api_gateway_v2_lambda_pattern(self):
        inv = _make_inventory(services={
            "api_gateways_v2": [{"id": "api2", "name": "HttpAPI"}],
            "lambda_functions": [
                {"id": "fn1", "name": "Handler"},
            ],
        })
        result = detect_patterns(inv)
        assert any("API Gateway" in p for p in result["patterns"])

    def test_ecs_pattern_detection(self):
        inv = _make_inventory(services={
            "ecs_clusters": [{"id": "cluster1", "name": "ProdCluster"}],
            "ecs_services": [{"id": "svc1", "name": "web-service"}],
        })
        result = detect_patterns(inv)
        assert any("Container workload" in p for p in result["patterns"])

    def test_eks_pattern_detection(self):
        inv = _make_inventory(services={
            "eks_clusters": [{"id": "eks1", "name": "K8sCluster"}],
        })
        result = detect_patterns(inv)
        assert any("Kubernetes" in p for p in result["patterns"])

    def test_alb_internet_facing(self):
        inv = _make_inventory(services={
            "load_balancers": [
                {"id": "lb1", "name": "PublicALB", "scheme": "internet-facing"},
                {"id": "lb2", "name": "InternalALB", "scheme": "internal"},
            ],
        })
        result = detect_patterns(inv)
        assert any("internet-facing" in p for p in result["patterns"])
        hints_text = " ".join(result["hints"])
        assert "Internet-facing" in hints_text
        assert "internal load balancer" in hints_text

    def test_sqs_sns_messaging_pattern(self):
        inv = _make_inventory(services={
            "sqs_queues": [
                {"id": "q1", "name": "orders-queue"},
                {"id": "q2", "name": "orders-dlq"},
            ],
            "sns_topics": [{"id": "t1", "name": "notifications"}],
        })
        result = detect_patterns(inv)
        assert any("Messaging" in p for p in result["patterns"])
        hints_text = " ".join(result["hints"])
        assert "dead-letter" in hints_text
        assert "fan-out" in hints_text

    def test_elasticache_rds_cache_aside(self):
        inv = _make_inventory(services={
            "elasticache_clusters": [{"id": "cache1", "name": "redis-cluster"}],
            "rds_instances": [{"id": "db1", "name": "mydb", "vpc_id": "vpc-1"}],
            "vpcs": [{"id": "vpc-1", "name": "VPC"}],
        })
        result = detect_patterns(inv)
        assert any("Cache-aside" in p for p in result["patterns"])

    def test_waf_detection(self):
        inv = _make_inventory(services={
            "waf_web_acls": [{"id": "waf1", "name": "MainWAF"}],
        })
        result = detect_patterns(inv)
        hints_text = " ".join(result["hints"])
        assert "WAF" in hints_text


# ---------------------------------------------------------------------------
# PlannerAgent._summarize_inventory tests
# ---------------------------------------------------------------------------

class TestSummarizeInventory:
    """Tests for PlannerAgent._summarize_inventory."""

    def _make_planner(self):
        return PlannerAgent(_mock_bedrock_agent())

    def test_compact_summary_fields(self):
        planner = self._make_planner()
        inv = _make_inventory(
            services={
                "ec2_instances": [
                    {"id": "i-123", "name": "web", "type": "t3.micro", "region": "us-east-1"},
                ],
            },
            account_id="111122223333",
            regions_scanned=["us-east-1"],
        )
        summary = planner._summarize_inventory(inv)
        assert summary["account_id"] == "111122223333"
        assert "us-east-1" in summary["regions"]
        entry = summary["services"]["ec2_instances"][0]
        assert entry["id"] == "i-123"
        assert entry["name"] == "web"
        assert entry["region"] == "us-east-1"

    def test_vpc_id_from_vpc_id_field(self):
        planner = self._make_planner()
        inv = _make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "name": "x", "vpc_id": "vpc-aaa", "region": "us-east-1"},
            ],
        })
        summary = planner._summarize_inventory(inv)
        assert summary["services"]["ec2_instances"][0]["vpc_id"] == "vpc-aaa"

    def test_vpc_id_from_vpc_config(self):
        planner = self._make_planner()
        inv = _make_inventory(services={
            "lambda_functions": [
                {"id": "fn1", "name": "fn", "vpc_config": {"VpcId": "vpc-bbb"}, "region": "us-east-1"},
            ],
        })
        summary = planner._summarize_inventory(inv)
        assert summary["services"]["lambda_functions"][0]["vpc_id"] == "vpc-bbb"

    def test_stack_name_from_tags(self):
        planner = self._make_planner()
        inv = _make_inventory(services={
            "s3_buckets": [
                {"id": "b1", "name": "bucket", "tags": {"aws:cloudformation:stack-name": "WebStack"}, "region": "us-east-1"},
            ],
        })
        summary = planner._summarize_inventory(inv)
        assert summary["services"]["s3_buckets"][0]["stack"] == "WebStack"

    def test_relationships_included(self):
        planner = self._make_planner()
        inv = _make_inventory(
            services={},
            relationships=[
                {"source": "a", "target": "b", "type": "origin"},
            ],
        )
        summary = planner._summarize_inventory(inv)
        assert len(summary["relationships"]) == 1
        assert summary["relationships"][0] == {"source": "a", "target": "b", "type": "origin"}


# ---------------------------------------------------------------------------
# JSON parsing / agent invoke tests (mocked Bedrock)
# ---------------------------------------------------------------------------

class TestPlannerParsing:
    """Tests for PlannerAgent.plan JSON parsing with mocked invoke."""

    def test_plan_parses_clean_json(self):
        agent = _mock_bedrock_agent()
        plan_json = {"direction": "down", "tiers": [], "edges": []}
        agent.invoke.return_value = json.dumps(plan_json)

        planner = PlannerAgent(agent)
        result = planner.plan(_empty_inventory())
        assert result == plan_json

    def test_plan_strips_markdown_fences(self):
        agent = _mock_bedrock_agent()
        plan_json = {"direction": "down", "tiers": [], "edges": []}
        agent.invoke.return_value = f"```json\n{json.dumps(plan_json)}\n```"

        planner = PlannerAgent(agent)
        result = planner.plan(_empty_inventory())
        assert result == plan_json


class TestGeneratorParsing:
    """Tests for GeneratorAgent.generate markdown fence stripping."""

    def test_generate_strips_markdown_fences(self):
        agent = _mock_bedrock_agent()
        d2_code = 'direction: down\nnode1: "Hello"'
        agent.invoke.return_value = f"```d2\n{d2_code}\n```"

        gen = GeneratorAgent(agent)
        result = gen.generate({"direction": "down", "tiers": [], "edges": []})
        assert result == d2_code

    def test_generate_clean_output(self):
        agent = _mock_bedrock_agent()
        d2_code = 'direction: down\nnode1: "Hello"'
        agent.invoke.return_value = d2_code

        gen = GeneratorAgent(agent)
        result = gen.generate({"direction": "down", "tiers": [], "edges": []})
        assert result == d2_code


class TestJudgeParsing:
    """Tests for JudgeAgent.judge JSON parsing."""

    def test_judge_parses_verdict_json(self):
        agent = _mock_bedrock_agent()
        verdict = {"pass": True, "score": 8, "feedback": "Good layout", "strengths": "Clear flow"}
        agent.invoke.return_value = json.dumps(verdict)

        judge = JudgeAgent(agent)
        result = judge.judge(b"\x89PNG fake image data", plan_summary="test")
        assert result == verdict
        # Verify invoke was called with image
        call_args = agent.invoke.call_args
        assert call_args.kwargs.get("images") or call_args[1].get("images") or (len(call_args[0]) >= 4 and call_args[0][3])

    def test_judge_strips_markdown_fences(self):
        agent = _mock_bedrock_agent()
        verdict = {"pass": False, "score": 4, "feedback": "Fix VPC", "strengths": "Colors"}
        agent.invoke.return_value = f"```json\n{json.dumps(verdict)}\n```"

        judge = JudgeAgent(agent)
        result = judge.judge(b"\x89PNG fake", plan_summary="")
        assert result == verdict
