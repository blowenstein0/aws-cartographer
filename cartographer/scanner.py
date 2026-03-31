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

        # Infer relationships after all scanning is complete
        inventory["relationships"] = self._infer_relationships(inventory["services"])
        return inventory

    def _infer_relationships(self, services):
        """Infer relationships between discovered resources."""
        relationships = []

        # Map resource IDs/ARNs for lookups
        resource_index = {}
        for service_name, resources in services.items():
            for r in resources:
                rid = r.get("id") or r.get("arn")
                if rid:
                    resource_index[rid] = {"service": service_name, "resource": r}

        # EC2 -> Security Groups
        for instance in services.get("ec2_instances", []):
            for sg_id in instance.get("security_groups", []):
                relationships.append({
                    "source": instance["id"],
                    "target": sg_id,
                    "type": "uses_security_group",
                })

        # EC2 -> Subnets -> VPC
        for instance in services.get("ec2_instances", []):
            subnet_id = instance.get("subnet_id")
            if subnet_id:
                relationships.append({
                    "source": instance["id"],
                    "target": subnet_id,
                    "type": "in_subnet",
                })

        # ELB -> Target Groups -> EC2/Lambda
        for lb in services.get("load_balancers", []):
            for tg_arn in lb.get("target_group_arns", []):
                relationships.append({
                    "source": lb["arn"],
                    "target": tg_arn,
                    "type": "routes_to",
                })

        # Lambda -> Event Source Mappings (DynamoDB, SQS, Kinesis)
        for fn in services.get("lambda_functions", []):
            for source_arn in fn.get("event_source_arns", []):
                relationships.append({
                    "source": source_arn,
                    "target": fn["arn"],
                    "type": "triggers",
                })

        # Lambda -> Environment variable references (S3, DynamoDB, SQS, etc.)
        for fn in services.get("lambda_functions", []):
            for env_val in fn.get("env_references", []):
                if env_val in resource_index:
                    relationships.append({
                        "source": fn["arn"],
                        "target": env_val,
                        "type": "references",
                    })

        # API Gateway -> Lambda integrations
        for api in services.get("api_gateways", []):
            for integration_uri in api.get("integration_uris", []):
                relationships.append({
                    "source": api["id"],
                    "target": integration_uri,
                    "type": "invokes",
                })

        # CloudFront -> S3/ELB origins
        for dist in services.get("cloudfront_distributions", []):
            for origin in dist.get("origins", []):
                relationships.append({
                    "source": dist["id"],
                    "target": origin,
                    "type": "origin",
                })

        # ECS Services -> Load Balancers
        for svc in services.get("ecs_services", []):
            for lb_arn in svc.get("load_balancer_arns", []):
                relationships.append({
                    "source": svc["arn"],
                    "target": lb_arn,
                    "type": "behind_load_balancer",
                })

        # SNS -> SQS subscriptions
        for sub in services.get("sns_subscriptions", []):
            if sub.get("protocol") == "sqs":
                relationships.append({
                    "source": sub["topic_arn"],
                    "target": sub["endpoint"],
                    "type": "publishes_to",
                })

        # Route53 -> ELB/CloudFront/S3 aliases
        for record in services.get("route53_records", []):
            alias_target = record.get("alias_target")
            if alias_target:
                relationships.append({
                    "source": record["name"],
                    "target": alias_target,
                    "type": "resolves_to",
                })

        return relationships
