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

    def generate(self, output_path):
        """Generate an architecture diagram and save to output_path.png."""
        account_id = self.inventory.get("account_id", "Unknown")

        with Diagram(
            f"AWS Architecture - Account {account_id}",
            filename=output_path,
            show=False,
            direction="TB",
            graph_attr={"fontsize": "14", "pad": "0.5"},
        ):
            nodes = {}

            for category, service_types in CATEGORY_MAP.items():
                # Check if any services in this category have resources
                has_resources = any(
                    self.services.get(st) for st in service_types
                )
                if not has_resources:
                    continue

                with Cluster(category):
                    for service_type in service_types:
                        resources = self.services.get(service_type, [])
                        if not resources:
                            continue

                        node_cls = SERVICE_NODE_MAP.get(service_type)
                        if not node_cls:
                            continue

                        # For large numbers of resources, group them
                        if len(resources) > 8:
                            label = f"{service_type.replace('_', ' ').title()}\n({len(resources)} resources)"
                            node = node_cls(label)
                            # Map all resource IDs to this grouped node
                            for r in resources:
                                rid = r.get("id") or r.get("arn")
                                if rid:
                                    nodes[rid] = node
                        else:
                            for r in resources:
                                rid = r.get("id") or r.get("arn")
                                label = self._truncate(r.get("name", rid), 25)
                                node = node_cls(label)
                                if rid:
                                    nodes[rid] = node

            # Draw relationships
            drawn = set()
            for rel in self.relationships:
                source_id = rel.get("source")
                target_id = rel.get("target")
                rel_type = rel.get("type", "")

                source_node = nodes.get(source_id)
                target_node = nodes.get(target_id)

                if source_node and target_node and source_node != target_node:
                    edge_key = (id(source_node), id(target_node), rel_type)
                    if edge_key not in drawn:
                        color = RELATIONSHIP_COLORS.get(rel_type, "#95A5A6")
                        source_node >> Edge(color=color, style="bold") >> target_node
                        drawn.add(edge_key)

    def _truncate(self, text, max_len):
        if len(text) <= max_len:
            return text
        return text[:max_len - 3] + "..."
