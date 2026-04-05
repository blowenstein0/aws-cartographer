"""Generate architecture diagrams from scan inventory using the diagrams library."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2, Lambda, ECS, EKS, Batch
from diagrams.aws.database import DDB, RDS, ElastiCache, Redshift
from diagrams.aws.network import ELB, ALB, NLB, CloudFront, Route53, APIGateway, NATGateway, VPC as VPCIcon
from diagrams.aws.storage import S3, EFS
from diagrams.aws.integration import SQS, SNS, Eventbridge, StepFunctions
from diagrams.aws.analytics import Kinesis
from diagrams.aws.security import IAM, KMS, SecretsManager, WAF, ACM
from diagrams.aws.management import Cloudwatch, Cloudtrail


# Map service types to diagram node classes
SERVICE_NODE_MAP = {
    "ec2_instances": EC2,
    "lambda_functions": Lambda,
    "ecs_clusters": ECS,
    "ecs_services": ECS,
    "eks_clusters": EKS,
    "batch_compute_environments": Batch,
    "s3_buckets": S3,
    "dynamodb_tables": DDB,
    "rds_instances": RDS,
    "rds_clusters": RDS,
    "elasticache_clusters": ElastiCache,
    "efs_file_systems": EFS,
    "redshift_clusters": Redshift,
    "load_balancers": ALB,
    "cloudfront_distributions": CloudFront,
    "route53_hosted_zones": Route53,
    "api_gateways": APIGateway,
    "api_gateways_v2": APIGateway,
    "nat_gateways": NATGateway,
    "sqs_queues": SQS,
    "sns_topics": SNS,
    "eventbridge_rules": Eventbridge,
    "step_functions": StepFunctions,
    "kinesis_streams": Kinesis,
    "kms_keys": KMS,
    "waf_web_acls": WAF,
    "acm_certificates": ACM,
    "cloudwatch_alarms": Cloudwatch,
    "cloudtrail_trails": Cloudtrail,
}

# Group services into categories for clustering
CATEGORY_MAP = {
    "Compute": ["ec2_instances", "lambda_functions", "ecs_clusters", "ecs_services", "eks_clusters", "batch_compute_environments"],
    "Storage & Database": ["s3_buckets", "dynamodb_tables", "rds_instances", "rds_clusters", "elasticache_clusters", "efs_file_systems", "redshift_clusters"],
    "Networking": ["load_balancers", "cloudfront_distributions", "route53_hosted_zones", "api_gateways", "api_gateways_v2", "nat_gateways"],
    "Messaging": ["sqs_queues", "sns_topics", "eventbridge_rules", "step_functions", "kinesis_streams"],
    "Security": ["kms_keys", "waf_web_acls", "acm_certificates"],
    "Monitoring": ["cloudwatch_alarms", "cloudtrail_trails"],
}

RELATIONSHIP_COLORS = {
    "routes_to": "#FF6B35",
    "triggers": "#4ECCDC",
    "invokes": "#3498DB",
    "origin": "#9B5B96",
    "publishes_to": "#E74C3C",
    "resolves_to": "#2ECC71",
    "in_subnet": "#BDC3C7",
    "member_of_security_group": "#BDC3C7",
    "behind_load_balancer": "#FF6B35",
    "iam_allowed_access": "#F39C12",
    "sg_network_path": "#1ABC9C",
}


class DiagramGenerator:
    def __init__(self, inventory):
        self.inventory = inventory
        self.services = inventory.get("services", {})
        self.relationships = inventory.get("relationships", [])

    def _build_vpc_map(self):
        """Build a mapping of VPC ID -> VPC name from inventory."""
        vpc_names = {}
        for vpc in self.services.get("vpcs", []):
            vpc_id = vpc.get("id")
            name = vpc.get("name", vpc_id)
            if name == vpc_id:
                name = f"Default VPC ({vpc_id})" if vpc.get("is_default") else vpc_id
            vpc_names[vpc_id] = name
        return vpc_names

    def _get_resource_vpc(self, resource):
        """Get the VPC ID for a resource, if any."""
        # Direct vpc_id field
        vpc_id = resource.get("vpc_id")
        if vpc_id:
            return vpc_id
        # Lambda vpc_config
        vpc_config = resource.get("vpc_config")
        if vpc_config and vpc_config.get("VpcId"):
            return vpc_config["VpcId"]
        return None

    def _register_node(self, nodes, resource, node):
        """Register a node under all possible lookup keys (id, arn, derived forms)."""
        rid = resource.get("id")
        arn = resource.get("arn")
        name = resource.get("name")
        if rid:
            nodes[rid] = node
        if arn:
            nodes[arn] = node
        # For S3 buckets, also register the ARN form if we only have an id
        if rid and resource.get("type") == "s3_bucket":
            nodes[f"arn:aws:s3:::{rid}"] = node
        # For CloudFront, register domain_name for resolves_to lookups
        domain = resource.get("domain_name")
        if domain:
            nodes[domain] = node
            nodes[f"{domain}."] = node  # Route53 uses trailing dot
        # For Route53 zones, register the zone name
        if name and resource.get("type") == "route53_hosted_zone":
            nodes[name] = node

    def _add_node(self, nodes, resource, node_cls):
        """Create a diagram node for a resource and register it."""
        rid = resource.get("id") or resource.get("arn")
        label = self._truncate(resource.get("name", rid), 30)
        node = node_cls(label)
        self._register_node(nodes, resource, node)
        return node

    def _add_grouped_node(self, nodes, resources, node_cls, service_type):
        """Create a single grouped node for many resources."""
        label = f"{service_type.replace('_', ' ').title()}\n({len(resources)})"
        node = node_cls(label)
        for r in resources:
            self._register_node(nodes, r, node)
        return node

    def generate(self, output_path):
        """Generate a tiered architecture diagram: DNS/CDN → Compute → Data."""
        account_id = self.inventory.get("account_id", "Unknown")
        vpc_names = self._build_vpc_map()

        # Skip rendering these as individual nodes
        SKIP = {"vpcs", "subnets", "security_groups", "iam_roles", "secrets",
                "cloudwatch_dashboards", "log_groups", "cloudwatch_alarms", "cloudtrail_trails"}

        # Architecture tiers — top to bottom flow
        TIERS = {
            "Edge / DNS": ["route53_hosted_zones", "cloudfront_distributions", "waf_web_acls", "acm_certificates"],
            "Networking": ["load_balancers", "api_gateways", "api_gateways_v2", "nat_gateways"],
            "Compute": ["ec2_instances", "lambda_functions", "ecs_clusters", "ecs_services",
                        "eks_clusters", "batch_compute_environments"],
            "Data": ["s3_buckets", "dynamodb_tables", "rds_instances", "rds_clusters",
                     "elasticache_clusters", "efs_file_systems", "redshift_clusters"],
            "Integration": ["sqs_queues", "sns_topics", "eventbridge_rules", "step_functions",
                            "kinesis_streams", "kms_keys"],
        }

        # VPC-able service types
        VPC_SERVICES = {"ec2_instances", "lambda_functions", "ecs_clusters", "ecs_services",
                        "eks_clusters", "load_balancers", "nat_gateways", "rds_instances",
                        "rds_clusters", "elasticache_clusters", "efs_file_systems", "redshift_clusters",
                        "batch_compute_environments"}

        with Diagram(
            f"AWS Architecture - Account {account_id}",
            filename=output_path,
            show=False,
            direction="TB",
            graph_attr={
                "fontsize": "24",
                "pad": "2.0",
                "ranksep": "2.0",
                "nodesep": "1.5",
                "dpi": "150",
            },
        ):
            nodes = {}

            for tier_name, service_types in TIERS.items():
                # Collect all resources for this tier
                tier_resources = {}  # {service_type: [resources]}
                for st in service_types:
                    if st in SKIP:
                        continue
                    resources = self.services.get(st, [])
                    if resources:
                        tier_resources[st] = resources

                if not tier_resources:
                    continue

                # Check if any resources in this tier belong to VPCs
                vpc_in_tier = {}  # {vpc_id: {service_type: [resources]}}
                non_vpc_in_tier = {}  # {service_type: [resources]}

                for st, resources in tier_resources.items():
                    if st in VPC_SERVICES:
                        for r in resources:
                            vpc_id = self._get_resource_vpc(r)
                            if vpc_id:
                                vpc_in_tier.setdefault(vpc_id, {}).setdefault(st, []).append(r)
                            else:
                                non_vpc_in_tier.setdefault(st, []).append(r)
                    else:
                        non_vpc_in_tier[st] = resources

                with Cluster(tier_name):
                    # Render non-VPC resources directly in the tier
                    for st, resources in non_vpc_in_tier.items():
                        self._render_service(nodes, st, resources)

                    # Render VPC sub-clusters within this tier
                    for vpc_id, svc_map in vpc_in_tier.items():
                        vpc_label = vpc_names.get(vpc_id, vpc_id)
                        with Cluster(f"VPC: {vpc_label}"):
                            for st, resources in svc_map.items():
                                self._render_service(nodes, st, resources)

            # Draw relationships
            drawn = set()
            for rel in self.relationships:
                source_id = rel.get("source")
                target_id = rel.get("target")
                rel_type = rel.get("type", "")

                source_node = self._resolve_node(nodes, source_id)
                target_node = self._resolve_node(nodes, target_id)

                if source_node and target_node and source_node != target_node:
                    edge_key = (id(source_node), id(target_node), rel_type)
                    if edge_key not in drawn:
                        color = RELATIONSHIP_COLORS.get(rel_type, "#95A5A6")
                        label = rel_type.replace("_", " ")
                        source_node >> Edge(color=color, style="bold", label=label) >> target_node
                        drawn.add(edge_key)

    def _render_service(self, nodes, service_type, resources):
        """Render resources for a service type, grouping if too many."""
        node_cls = SERVICE_NODE_MAP.get(service_type)
        if not node_cls:
            return
        if len(resources) > 8:
            self._add_grouped_node(nodes, resources, node_cls, service_type)
        else:
            for r in resources:
                self._add_node(nodes, r, node_cls)

    def _resolve_node(self, nodes, ref_id):
        """Look up a node by ID, trying multiple key formats."""
        if not ref_id:
            return None
        # Direct match
        node = nodes.get(ref_id)
        if node:
            return node
        # S3 domain-style origin: "bucketname.s3.us-east-1.amazonaws.com"
        if ".s3." in ref_id and ".amazonaws.com" in ref_id:
            bucket_name = ref_id.split(".s3.")[0]
            node = nodes.get(bucket_name) or nodes.get(f"arn:aws:s3:::{bucket_name}")
            if node:
                return node
        # ARN with wildcard suffix (e.g. arn:aws:s3:::bucket/*)
        if ref_id.endswith("/*"):
            return nodes.get(ref_id[:-2])
        return None

    def _truncate(self, text, max_len):
        if len(text) <= max_len:
            return text
        return text[:max_len - 3] + "..."
