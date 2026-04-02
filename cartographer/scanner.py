"""Main scanner orchestrator - assumes role and coordinates service scanners."""

import datetime

import boto3
from rich.console import Console

from cartographer.scanners.compute import ComputeScanner
from cartographer.scanners.storage import StorageScanner
from cartographer.scanners.networking import NetworkingScanner
from cartographer.scanners.messaging import MessagingScanner
from cartographer.scanners.security import SecurityScanner
from cartographer.scanners.monitoring import MonitoringScanner
from cartographer.scanners.database import DatabaseScanner
from cartographer.scanners.analytics import AnalyticsScanner
from cartographer.scanners.application import ApplicationScanner
from cartographer.scanners.developer import DeveloperToolsScanner
from cartographer.scanners.ml import MLScanner

console = Console()


class Scanner:
    def __init__(self, role_arn, region=None, session_name="cartographer", external_id=None):
        self.role_arn = role_arn
        self.region = region
        self.session_name = session_name
        self.external_id = external_id
        self.credentials = None
        self.account_id = None

    def assume_role(self):
        """Assume the target IAM role via STS."""
        sts = boto3.client("sts")
        params = {
            "RoleArn": self.role_arn,
            "RoleSessionName": self.session_name,
            "DurationSeconds": 3600,
        }
        if self.external_id:
            params["ExternalId"] = self.external_id

        response = sts.assume_role(**params)
        self.credentials = response["Credentials"]
        self.account_id = response["AssumedRoleUser"]["Arn"].split(":")[4]

    def _get_session(self, region):
        """Create a boto3 session with assumed role credentials for a given region."""
        return boto3.Session(
            aws_access_key_id=self.credentials["AccessKeyId"],
            aws_secret_access_key=self.credentials["SecretAccessKey"],
            aws_session_token=self.credentials["SessionToken"],
            region_name=region,
        )

    def discover_regions(self):
        """Discover all enabled regions, or return the single specified region."""
        if self.region:
            return [self.region]

        session = self._get_session("us-east-1")
        ec2 = session.client("ec2")
        response = ec2.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )
        return sorted([r["RegionName"] for r in response["Regions"]])

    def scan_all(self, regions):
        """Run all scanners across all regions and return consolidated inventory."""
        inventory = {
            "account_id": self.account_id,
            "scan_timestamp": datetime.datetime.utcnow().isoformat(),
            "regions_scanned": regions,
            "services": {},
            "relationships": [],
        }

        scanner_classes = [
            ComputeScanner,
            StorageScanner,
            NetworkingScanner,
            MessagingScanner,
            SecurityScanner,
            MonitoringScanner,
            DatabaseScanner,
            AnalyticsScanner,
            ApplicationScanner,
            DeveloperToolsScanner,
            MLScanner,
        ]

        for region in regions:
            session = self._get_session(region)
            console.print(f"  [dim]Scanning {region}...[/dim]")

            for scanner_cls in scanner_classes:
                scanner = scanner_cls(session, region)
                try:
                    results = scanner.scan()
                    for service_name, resources in results.items():
                        if service_name not in inventory["services"]:
                            inventory["services"][service_name] = []
                        inventory["services"][service_name].extend(resources)
                except Exception as e:
                    console.print(f"  [yellow]Warning: {scanner_cls.__name__} failed in {region}: {e}[/yellow]")

        # Resolve relationships from actual AWS configuration
        inventory["relationships"] = self._resolve_relationships(inventory["services"])
        return inventory

    def _resolve_relationships(self, services):
        """Resolve relationships from actual AWS configuration data.

        Every relationship here comes from a concrete AWS API field --
        no heuristics, no assumptions.
        """
        relationships = []

        # Build indexes for cross-referencing
        resource_by_arn = {}
        resource_by_id = {}
        for service_name, resources in services.items():
            for r in resources:
                if r.get("arn"):
                    resource_by_arn[r["arn"]] = r
                if r.get("id"):
                    resource_by_id[r["id"]] = r

        # --- Configuration-based relationships (from AWS API fields) ---

        # EC2 instances are placed in security groups and subnets
        for instance in services.get("ec2_instances", []):
            for sg_id in instance.get("security_groups", []):
                relationships.append({
                    "source": instance["id"],
                    "target": sg_id,
                    "type": "member_of_security_group",
                })
            if instance.get("subnet_id"):
                relationships.append({
                    "source": instance["id"],
                    "target": instance["subnet_id"],
                    "type": "in_subnet",
                })

        # Load balancers -> their target groups
        for lb in services.get("load_balancers", []):
            for tg_arn in lb.get("target_group_arns", []):
                relationships.append({
                    "source": lb["arn"],
                    "target": tg_arn,
                    "type": "routes_to",
                })

        # Lambda event source mappings (configured in AWS, not inferred)
        for fn in services.get("lambda_functions", []):
            for source_arn in fn.get("event_source_arns", []):
                relationships.append({
                    "source": source_arn,
                    "target": fn["arn"],
                    "type": "triggers",
                })

        # API Gateway -> configured integrations
        for api in services.get("api_gateways", []):
            for integration_uri in api.get("integration_uris", []):
                relationships.append({
                    "source": api["id"],
                    "target": integration_uri,
                    "type": "invokes",
                })

        # CloudFront -> configured origins
        for dist in services.get("cloudfront_distributions", []):
            for origin in dist.get("origins", []):
                relationships.append({
                    "source": dist["id"],
                    "target": origin,
                    "type": "origin",
                })

        # ECS services -> registered load balancers
        for svc in services.get("ecs_services", []):
            for lb_arn in svc.get("load_balancer_arns", []):
                relationships.append({
                    "source": svc["arn"],
                    "target": lb_arn,
                    "type": "behind_load_balancer",
                })

        # SNS subscriptions (configured, not inferred)
        for sub in services.get("sns_subscriptions", []):
            if sub.get("protocol") == "sqs":
                relationships.append({
                    "source": sub["topic_arn"],
                    "target": sub["endpoint"],
                    "type": "publishes_to",
                })

        # Route53 alias records -> their targets
        for record in services.get("route53_records", []):
            alias_target = record.get("alias_target")
            if alias_target:
                relationships.append({
                    "source": record["name"],
                    "target": alias_target,
                    "type": "resolves_to",
                })

        # --- IAM policy-based relationships ---

        # Build role ARN -> role data lookup
        role_by_arn = {}
        for role in services.get("iam_roles", []):
            role_by_arn[role["arn"]] = role

        # For each resource with an IAM role, resolve what the policy allows
        role_bearing_resources = []
        for fn in services.get("lambda_functions", []):
            if fn.get("role"):
                role_bearing_resources.append((fn["arn"], fn["role"]))
        for inst in services.get("ec2_instances", []):
            if inst.get("iam_role"):
                role_bearing_resources.append((inst["id"], inst["iam_role"]))
        for svc in services.get("ecs_services", []):
            if svc.get("task_role_arn"):
                role_bearing_resources.append((svc["arn"], svc["task_role_arn"]))

        for resource_id, role_arn in role_bearing_resources:
            role_data = role_by_arn.get(role_arn)
            if not role_data:
                continue
            for allowed_arn in role_data.get("allowed_resources", []):
                if allowed_arn == "*":
                    continue
                # Match against discovered resources
                target = resource_by_arn.get(allowed_arn)
                if target:
                    relationships.append({
                        "source": resource_id,
                        "target": allowed_arn,
                        "type": "iam_allowed_access",
                    })
                else:
                    # Try prefix matching for wildcard resource ARNs
                    # e.g. "arn:aws:s3:::my-bucket/*" should match "arn:aws:s3:::my-bucket"
                    base_arn = allowed_arn.rstrip("/*").rstrip("*")
                    if base_arn and base_arn in resource_by_arn:
                        relationships.append({
                            "source": resource_id,
                            "target": base_arn,
                            "type": "iam_allowed_access",
                        })

        # --- Security group network connectivity ---

        # Build SG -> resources-in-that-SG index
        sg_members = {}
        for inst in services.get("ec2_instances", []):
            for sg_id in inst.get("security_groups", []):
                sg_members.setdefault(sg_id, []).append(inst["id"])
        for lb in services.get("load_balancers", []):
            for sg_id in lb.get("security_groups", []):
                sg_members.setdefault(sg_id, []).append(lb.get("arn") or lb["id"])
        for rds in services.get("rds_instances", []):
            for sg_id in rds.get("security_groups", []):
                sg_members.setdefault(sg_id, []).append(rds["arn"])

        # SG inbound rules that reference another SG -> network path
        sg_index = {sg["id"]: sg for sg in services.get("security_groups", [])}
        seen_network_edges = set()
        for sg in services.get("security_groups", []):
            for rule in sg.get("inbound_rules", []):
                for source_sg_id in rule.get("source_sg_ids", []):
                    # Resources in source_sg_id can reach resources in sg["id"]
                    sources = sg_members.get(source_sg_id, [])
                    targets = sg_members.get(sg["id"], [])
                    for src in sources:
                        for tgt in targets:
                            if src == tgt:
                                continue
                            edge_key = (src, tgt)
                            if edge_key not in seen_network_edges:
                                port_desc = ""
                                if rule.get("from_port") and rule.get("to_port"):
                                    if rule["from_port"] == rule["to_port"]:
                                        port_desc = str(rule["from_port"])
                                    else:
                                        port_desc = f"{rule['from_port']}-{rule['to_port']}"
                                relationships.append({
                                    "source": src,
                                    "target": tgt,
                                    "type": "sg_network_path",
                                    "port": port_desc,
                                    "protocol": rule.get("protocol", ""),
                                    "source_sg": source_sg_id,
                                    "target_sg": sg["id"],
                                })
                                seen_network_edges.add(edge_key)

        return relationships
