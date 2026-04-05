"""Bedrock Claude agents for agentic diagram generation."""

import json
import base64
from collections import defaultdict

import boto3


class BedrockAgent:
    """Wrapper for invoking Claude on Amazon Bedrock."""

    def __init__(self, region="us-east-1", model_id="us.anthropic.claude-haiku-4-5-20251001-v1:0"):
        self.client = boto3.client("bedrock-runtime", region_name=region)
        self.model_id = model_id

    def invoke(self, system_prompt, user_message, max_tokens=4096, images=None):
        """Invoke Claude with a system prompt and user message."""
        content = []
        if images:
            for img_bytes, media_type in images:
                content.append({
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": media_type,
                        "data": base64.standard_b64encode(img_bytes).decode("utf-8"),
                    },
                })
        content.append({"type": "text", "text": user_message})

        response = self.client.invoke_model(
            modelId=self.model_id,
            contentType="application/json",
            accept="application/json",
            body=json.dumps({
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": max_tokens,
                "system": system_prompt,
                "messages": [{"role": "user", "content": content}],
            }),
        )

        result = json.loads(response["body"].read())
        return result["content"][0]["text"]


# ---------------------------------------------------------------------------
# Pattern detection — analyze inventory and produce layout hints
# ---------------------------------------------------------------------------

def detect_patterns(inventory):
    """Analyze inventory for common AWS architecture patterns and return layout hints.

    Returns a dict with:
      - stacks: {stack_name: {service_type: [resources]}}
      - patterns: list of detected pattern descriptions
      - vpc_membership: {vpc_id: {vpc_name, ec2: [], lambda: [], rds: [], ...}}
      - static_sites: [{domain, route53_zone, cloudfront_id, s3_bucket}]
      - hints: list of layout instruction strings for the planner
    """
    services = inventory.get("services", {})
    relationships = inventory.get("relationships", [])
    result = {
        "stacks": {},
        "patterns": [],
        "vpc_membership": {},
        "static_sites": [],
        "hints": [],
    }

    # --- Group resources by CloudFormation stack ---
    stacks = defaultdict(lambda: defaultdict(list))
    for stype, resources in services.items():
        for r in resources:
            stack = (r.get("tags") or {}).get("aws:cloudformation:stack-name")
            if stack:
                stacks[stack][stype].append(r)
    result["stacks"] = {k: dict(v) for k, v in stacks.items()}

    if stacks:
        result["patterns"].append(f"Found {len(stacks)} CloudFormation stacks: {', '.join(stacks.keys())}")
        result["hints"].append(
            "Group resources by their CloudFormation stack. Each stack is a logical application. "
            "Show stack names as container labels."
        )

    # --- Map VPC membership ---
    vpcs = {v["id"]: v.get("name", v["id"]) for v in services.get("vpcs", [])}
    vpc_members = defaultdict(lambda: {"name": "", "resources": defaultdict(list)})

    for stype in ["ec2_instances", "lambda_functions", "rds_instances", "rds_clusters",
                   "elasticache_clusters", "ecs_clusters", "ecs_services", "load_balancers",
                   "nat_gateways"]:
        for r in services.get(stype, []):
            vpc_id = r.get("vpc_id") or (r.get("vpc_config") or {}).get("VpcId")
            if vpc_id:
                vpc_members[vpc_id]["name"] = vpcs.get(vpc_id, vpc_id)
                vpc_members[vpc_id]["resources"][stype].append(
                    r.get("name") or r.get("id") or r.get("arn")
                )

    result["vpc_membership"] = dict(vpc_members)
    if vpc_members:
        result["hints"].append(
            "CRITICAL: EC2 instances, RDS, Lambda (with VPC config), and other VPC-bound resources "
            "MUST be placed INSIDE their VPC container. Do NOT create a separate 'Networking' tier "
            "with VPC nodes — the VPC IS the container. Example: "
            "vpc_hn: 'HnMonitor VPC' { ec2_hn: 'HnMonitor EC2' { shape: hexagon } }"
        )

    # --- Detect static site pattern: Route53 → CloudFront → S3 ---
    cf_distributions = {d.get("id"): d for d in services.get("cloudfront_distributions", [])}
    r53_zones = services.get("route53_hosted_zones", [])
    s3_buckets = {b.get("id"): b for b in services.get("s3_buckets", [])}

    # Build CF → S3 origin map
    cf_to_s3 = {}
    for rel in relationships:
        if rel.get("type") == "origin":
            cf_id = rel["source"]
            target = rel["target"]
            # Extract bucket name from S3 domain
            bucket_name = target.split(".s3.")[0] if ".s3." in target else target
            if bucket_name in s3_buckets:
                cf_to_s3[cf_id] = bucket_name

    # Build Route53 → CF map
    r53_to_cf = {}
    for rel in relationships:
        if rel.get("type") == "resolves_to":
            domain = rel["source"]
            target = rel["target"].rstrip(".")
            # Match to CF by domain_name
            for cf_id, cf in cf_distributions.items():
                if cf.get("domain_name") == target:
                    r53_to_cf.setdefault(cf_id, []).append(domain)

    for cf_id, domains in r53_to_cf.items():
        s3_bucket = cf_to_s3.get(cf_id)
        cf = cf_distributions.get(cf_id, {})
        site = {
            "domains": domains,
            "cloudfront_id": cf_id,
            "cloudfront_domain": cf.get("domain_name"),
            "s3_bucket": s3_bucket,
        }
        result["static_sites"].append(site)

    if result["static_sites"]:
        sites_desc = []
        for s in result["static_sites"]:
            sites_desc.append(f"{', '.join(s['domains'])} → CF {s['cloudfront_id']} → S3 {s['s3_bucket']}")
        result["patterns"].append(f"Static site pattern(s): {'; '.join(sites_desc)}")
        result["hints"].append(
            "Show each static site as a clear vertical flow: Route53 domain → CloudFront → S3 bucket. "
            "Group each site's resources together. These are the most important data flows to show."
        )

    # --- Detect CDK/CloudFormation infrastructure Lambdas ---
    infra_lambda_prefixes = [
        "CustomS3AutoDeleteObjects", "CustomCDKBucketDeployment",
        "LogRetention", "Custom::", "CdkJsonStringify",
        "AWS679f53fac002430cb0da5b7982bd2287",  # CDK custom resource handler
    ]
    cdk_lambdas = []
    app_lambdas = []
    for fn in services.get("lambda_functions", []):
        name = fn.get("name", "")
        if any(prefix in name for prefix in infra_lambda_prefixes):
            cdk_lambdas.append(name)
        else:
            app_lambdas.append(name)

    if cdk_lambdas:
        result["patterns"].append(f"{len(cdk_lambdas)} CDK/CloudFormation infrastructure Lambdas")
        result["hints"].append(
            f"Collapse the {len(cdk_lambdas)} infrastructure Lambdas into a single node "
            f"labeled 'Infra Lambdas ({len(cdk_lambdas)})'. Show application Lambdas "
            f"as individual nodes: {', '.join(app_lambdas)}"
        )

    # --- Detect API Gateway + Lambda pattern ---
    api_gateways = services.get("api_gateways", []) + services.get("api_gateways_v2", [])
    if api_gateways and app_lambdas:
        result["patterns"].append(
            f"API Gateway pattern: {len(api_gateways)} API(s) likely fronting Lambda functions"
        )
        result["hints"].append(
            "Show API Gateway → Lambda → data store flow. "
            "API Gateways are entry points, place them above their Lambda backends."
        )

    # --- Detect ECS/EKS container workloads ---
    ecs_services = services.get("ecs_services", [])
    ecs_clusters = services.get("ecs_clusters", [])
    eks_clusters = services.get("eks_clusters", [])
    if ecs_services or ecs_clusters:
        result["patterns"].append(
            f"Container workload: {len(ecs_clusters)} ECS cluster(s), {len(ecs_services)} service(s)"
        )
        result["hints"].append(
            "ECS services run inside their VPC. Place them inside VPC containers. "
            "Show ALB → ECS Service → data store flow."
        )
    if eks_clusters:
        result["patterns"].append(f"Kubernetes: {len(eks_clusters)} EKS cluster(s)")
        result["hints"].append(
            "EKS clusters run inside VPCs. Show ALB/NLB → EKS → data store flow."
        )

    # --- Detect ALB → target patterns ---
    load_balancers = services.get("load_balancers", [])
    if load_balancers:
        internet_facing = [lb for lb in load_balancers if lb.get("scheme") == "internet-facing"]
        internal = [lb for lb in load_balancers if lb.get("scheme") != "internet-facing"]
        if internet_facing:
            result["patterns"].append(f"{len(internet_facing)} internet-facing load balancer(s)")
            result["hints"].append(
                "Internet-facing ALBs are VPC entry points. Place them at the top of their VPC container, "
                "with arrows flowing down to EC2/ECS/Lambda targets."
            )
        if internal:
            result["hints"].append(
                f"{len(internal)} internal load balancer(s) — place between tiers within the VPC."
            )

    # --- Detect SQS/SNS messaging patterns ---
    sqs_queues = services.get("sqs_queues", [])
    sns_topics = services.get("sns_topics", [])
    if sqs_queues:
        dlq_queues = [q for q in sqs_queues if "dlq" in q.get("name", "").lower() or "dead" in q.get("name", "").lower()]
        result["patterns"].append(f"Messaging: {len(sqs_queues)} SQS queue(s), {len(sns_topics)} SNS topic(s)")
        if dlq_queues:
            result["hints"].append(
                f"{len(dlq_queues)} dead-letter queue(s) detected. Show DLQ connected to its source queue with a dashed edge."
            )
    if sns_topics and sqs_queues:
        result["hints"].append(
            "SNS → SQS fan-out pattern likely present. Show SNS topic with arrows to each subscribing SQS queue."
        )

    # --- Detect Step Functions workflows ---
    step_functions = services.get("step_functions", [])
    if step_functions:
        result["patterns"].append(f"Orchestration: {len(step_functions)} Step Functions state machine(s)")
        result["hints"].append(
            "Step Functions orchestrate Lambda functions. Show the state machine with arrows to the Lambdas it invokes."
        )

    # --- Detect EventBridge rules ---
    eb_rules = services.get("eventbridge_rules", [])
    if eb_rules:
        result["patterns"].append(f"Event-driven: {len(eb_rules)} EventBridge rule(s)")
        result["hints"].append(
            "EventBridge rules trigger targets (Lambda, SQS, Step Functions). "
            "Show EventBridge as a hub with arrows to its targets."
        )

    # --- Detect Kinesis/Firehose streaming ---
    kinesis = services.get("kinesis_streams", [])
    if kinesis:
        result["patterns"].append(f"Streaming: {len(kinesis)} Kinesis stream(s)")
        result["hints"].append(
            "Kinesis streams show data pipeline flow: producers → Kinesis → consumers (Lambda/Firehose → S3)."
        )

    # --- Detect RDS with read replicas or Multi-AZ ---
    rds_instances = services.get("rds_instances", [])
    rds_clusters = services.get("rds_clusters", [])
    if rds_instances or rds_clusters:
        multi_az = [db for db in rds_instances if db.get("multi_az")]
        replicas = [db for db in rds_instances if db.get("read_replica_source")]
        if multi_az:
            result["hints"].append(f"{len(multi_az)} Multi-AZ RDS instance(s) — note this in the label.")
        if replicas:
            result["hints"].append(
                f"{len(replicas)} read replica(s) — show with dashed arrow from primary to replica."
            )
        result["hints"].append(
            "RDS/Aurora instances go inside their VPC container, in the data tier (bottom of VPC)."
        )

    # --- Detect ElastiCache (cache-aside pattern) ---
    elasticache = services.get("elasticache_clusters", [])
    if elasticache and (rds_instances or rds_clusters):
        result["patterns"].append(f"Cache-aside pattern: {len(elasticache)} ElastiCache cluster(s) with RDS")
        result["hints"].append(
            "ElastiCache sits between compute and RDS in the VPC. "
            "Show: compute → ElastiCache (cache check) → RDS (on miss)."
        )

    # --- Detect Secrets Manager / KMS ---
    secrets = services.get("secrets", [])
    kms_keys = services.get("kms_keys", [])
    if secrets:
        result["hints"].append(
            f"{len(secrets)} secret(s) in Secrets Manager. Show connections from Lambda/EC2 that consume them."
        )
    if kms_keys:
        result["hints"].append(
            f"{len(kms_keys)} KMS key(s). Show KMS connected to the resources it encrypts (S3, RDS, DynamoDB, EBS)."
        )

    # --- Detect CloudTrail ---
    trails = services.get("cloudtrail_trails", [])
    if trails:
        result["hints"].append(
            "CloudTrail trails log to S3. Show CloudTrail → S3 bucket connection."
        )

    # --- Detect DynamoDB tables that belong to an app ---
    ddb_tables = services.get("dynamodb_tables", [])
    if ddb_tables:
        prefixes = defaultdict(list)
        for t in ddb_tables:
            name = t.get("name", "")
            prefix = name.rsplit("-", 1)[0] if "-" in name else name
            prefixes[prefix].append(name)
        for prefix, tables in prefixes.items():
            if len(tables) > 1:
                result["hints"].append(
                    f"DynamoDB tables {', '.join(tables)} share prefix '{prefix}' — "
                    f"group them together as one application's data."
                )

    # --- Detect S3 event notifications ---
    # (inferred from Lambda event source mappings pointing to S3)
    for fn in services.get("lambda_functions", []):
        for arn in fn.get("event_source_arns", []):
            if ":s3:" in str(arn) or "s3.amazonaws.com" in str(arn):
                result["patterns"].append("S3 event-driven: Lambda triggered by S3 notifications")
                result["hints"].append(
                    "S3 → Lambda event pattern detected. Show S3 bucket with arrow to Lambda labeled 'event notification'."
                )
                break

    # --- Detect WAF ---
    waf_acls = services.get("waf_web_acls", [])
    if waf_acls:
        result["hints"].append(
            f"{len(waf_acls)} WAF web ACL(s). Place WAF in front of CloudFront or ALB it protects."
        )

    # --- General layout hints ---
    result["hints"].extend([
        "The diagram MUST flow top-to-bottom: DNS/CDN → edge/WAF → compute → data.",
        "Do NOT create a separate 'Networking' or 'VPC' tier. VPCs are containers that wrap their resources.",
        "Do NOT put a VPC node inside a VPC container — the container IS the VPC.",
        "Every edge must connect two visible nodes. Don't reference nodes that don't exist.",
    ])

    return result


class PlannerAgent:
    """Analyzes inventory and produces a diagram layout plan."""

    SYSTEM_PROMPT = """\
You are an expert AWS solutions architect creating an architecture diagram layout plan.

You understand how AWS services connect in common architecture patterns:

FRONTEND & DELIVERY:
- Static sites: Route53 → CloudFront → S3 (origin)
- SPAs: Route53 → CloudFront → S3 (frontend) + API Gateway (backend origin)
- WAF sits in front of CloudFront or ALB, filtering traffic before it reaches the origin
- ACM certificates are attached to CloudFront distributions or ALB listeners

API & COMPUTE:
- REST/HTTP APIs: Route53 → CloudFront/ALB → API Gateway → Lambda → DynamoDB/RDS/S3
- Container workloads: Route53 → ALB → ECS Service (in VPC) → RDS/ElastiCache/DynamoDB
- Kubernetes: Route53 → ALB/NLB → EKS (in VPC) → RDS/ElastiCache/DynamoDB
- EC2 apps: Route53 → ALB → EC2 (in VPC private subnet) → RDS/ElastiCache
- Batch processing: EventBridge/S3 event → AWS Batch → S3/DynamoDB

MULTI-TIER VPC LAYOUT:
- Public subnet: ALB, NAT Gateway, Bastion hosts
- Private subnet: EC2, ECS tasks, Lambda (VPC-attached), EKS pods
- Isolated/data subnet: RDS, ElastiCache, Redshift, EFS
- NAT Gateway enables private subnet resources to reach the internet
- Security groups control traffic between tiers

EVENT-DRIVEN & MESSAGING:
- Fan-out: SNS topic → multiple SQS queues → Lambda consumers
- Decoupled: Producer → SQS → Lambda consumer → DynamoDB/S3
- Event bus: EventBridge rules → Lambda/SQS/Step Functions targets
- Orchestration: Step Functions → multiple Lambda functions → DynamoDB/S3/SQS
- S3 events: S3 bucket notification → Lambda/SQS
- Kinesis/Firehose: Producer → Kinesis stream → Lambda/Firehose → S3/Redshift

DATA & ANALYTICS:
- Data lake: Kinesis/Firehose → S3 (raw) → Glue → S3 (curated) → Athena/Redshift
- ETL: S3 → Glue crawler → Glue job → RDS/Redshift
- Cache-aside: App → ElastiCache (check cache) → RDS (on miss)
- RDS read replicas: Writer instance → read replicas (for read scaling)
- DynamoDB streams: DynamoDB → DynamoDB Stream → Lambda → S3/SNS

SECURITY & SECRETS:
- Secrets Manager: Lambda/EC2 pull secrets at runtime for DB credentials, API keys
- KMS: encrypts S3 buckets, RDS instances, DynamoDB tables, EBS volumes, SQS queues
- WAF web ACLs: attached to CloudFront or ALB to filter malicious requests
- IAM roles: assumed by Lambda, EC2, ECS tasks to access other services

MONITORING & OPERATIONS:
- CloudWatch alarms → SNS → Lambda/email (alerting pipeline)
- CloudWatch Logs: Lambda/EC2/ECS → Log Groups → Metric Filters → Alarms
- CloudTrail → S3 (audit logging)
- X-Ray: traces across Lambda → API Gateway → DynamoDB

CRITICAL layout rules:
- VPCs are CONTAINERS, not nodes. Resources go INSIDE the VPC container.
- Within a VPC, group by subnet tier if subnet data is available (public/private/isolated).
- Do NOT create a separate "Networking" tier with VPC nodes pointing to compute.
- Do NOT put a VPC node inside a VPC container. The container IS the VPC.
- CDK/CloudFormation infrastructure Lambdas (CustomS3AutoDeleteObjects, CustomCDKBucketDeployment, \
Custom::*, LogRetention) are NOT application code. Collapse them into one node.
- Group resources by application stack (from CloudFormation tags) when possible.
- ALBs/NLBs go at the edge of VPC containers, as entry points.
- RDS/ElastiCache go at the bottom of VPC containers, as data stores.
- NAT Gateways go in the public subnet area if subnet tiers are shown.
- Show KMS/Secrets Manager connections only to the resources they encrypt/serve.

Output a JSON plan:
{
  "direction": "down",
  "tiers": [
    {
      "name": "Tier Name",
      "groups": [
        {
          "name": "Group Name",
          "is_vpc": false,
          "nodes": [
            {"id": "resource-id", "label": "Display Name", "service": "ec2|lambda|s3|etc"}
          ],
          "collapsed": [
            {"service": "iam_roles", "count": 26, "label": "IAM Roles (26)"}
          ]
        }
      ]
    }
  ],
  "edges": [
    {"from": "source-id", "to": "target-id", "label": "edge label"}
  ]
}

Rules:
- Max ~100 visible nodes. Collapse only when a single service type has 10+ resources.
- Show all edges: data flow (origin, resolves_to, reads/writes, triggers, invokes, publishes_to) \
and structural (in_subnet, member_of_security_group, iam_allowed_access).
- Every edge must connect two nodes that exist in the plan.
- Use short labels. Truncate long CloudFormation-generated names.
"""

    def __init__(self, bedrock_agent):
        self.agent = bedrock_agent

    def plan(self, inventory):
        """Produce a layout plan from the inventory."""
        summary = self._summarize_inventory(inventory)
        patterns = detect_patterns(inventory)

        user_msg = "Here is the AWS inventory:\n\n"
        user_msg += f"```json\n{json.dumps(summary, indent=2, default=str)}\n```\n\n"

        if patterns["patterns"]:
            user_msg += "Detected architecture patterns:\n"
            for p in patterns["patterns"]:
                user_msg += f"- {p}\n"
            user_msg += "\n"

        if patterns["hints"]:
            user_msg += "Layout hints (follow these):\n"
            for h in patterns["hints"]:
                user_msg += f"- {h}\n"
            user_msg += "\n"

        if patterns["vpc_membership"]:
            user_msg += "VPC membership (put these resources INSIDE their VPC container):\n"
            for vpc_id, info in patterns["vpc_membership"].items():
                user_msg += f"- VPC '{info['name']}' ({vpc_id}): "
                parts = []
                for stype, names in info["resources"].items():
                    parts.append(f"{stype}: {', '.join(names)}")
                user_msg += "; ".join(parts) + "\n"
            user_msg += "\n"

        user_msg += "Produce the JSON layout plan. Return ONLY valid JSON, no markdown fences."

        response = self.agent.invoke(self.SYSTEM_PROMPT, user_msg, max_tokens=4096)

        text = response.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1]
        if text.endswith("```"):
            text = text[:-3].strip()
        return json.loads(text)

    def _summarize_inventory(self, inventory):
        """Create a compact inventory summary for the planner."""
        summary = {
            "account_id": inventory.get("account_id"),
            "regions": inventory.get("regions_scanned", []),
            "services": {},
            "relationships": [],
        }
        for stype, resources in inventory.get("services", {}).items():
            compact = []
            for r in resources:
                entry = {
                    "id": r.get("id") or r.get("arn"),
                    "name": r.get("name", ""),
                    "type": r.get("type", stype),
                    "region": r.get("region", "global"),
                }
                if r.get("vpc_id"):
                    entry["vpc_id"] = r["vpc_id"]
                if (r.get("vpc_config") or {}).get("VpcId"):
                    entry["vpc_id"] = r["vpc_config"]["VpcId"]
                tags = r.get("tags", {})
                stack = tags.get("aws:cloudformation:stack-name")
                if stack:
                    entry["stack"] = stack
                compact.append(entry)
            summary["services"][stype] = compact

        for rel in inventory.get("relationships", []):
            summary["relationships"].append({
                "source": rel.get("source", ""),
                "target": rel.get("target", ""),
                "type": rel.get("type", ""),
            })
        return summary


class GeneratorAgent:
    """Generates D2 diagram code from a layout plan."""

    SYSTEM_PROMPT = """\
You are a D2 diagram code generator for AWS architecture diagrams. Given a layout plan, \
produce valid D2 code that renders a clear, professional diagram.

D2 syntax reference:
- Nodes: `node_id: "Label" { shape: hexagon; style.fill: "#FF9900" }`
- Containers: `vpc1: "VPC Name" { ... nested nodes ... }`
- Edges: `node_a -> node_b: "label" { style.stroke: "#color" }`
- Direction: `direction: down`

Shapes and colors by AWS service category:
- Compute (EC2, Lambda, ECS, EKS): shape: hexagon, style.fill: "#FF9900"
- Storage/Database (S3, DynamoDB, RDS): shape: cylinder, style.fill: "#3B48CC"
- Networking (CloudFront, Route53, ALB): shape: cloud, style.fill: "#8C4FFF"
- Messaging (SQS, SNS, EventBridge): shape: queue, style.fill: "#E7157B"
- Security (WAF, ACM, Secrets): shape: diamond, style.fill: "#DD344C"
- Monitoring (CloudWatch): shape: oval, style.fill: "#E7157B"

Do NOT use remote icon URLs or shape: image. They may be blocked.

Valid style properties ONLY:
- style.fill, style.stroke, style.stroke-width (1-15), style.stroke-dash (number)
- style.opacity (0.0-1.0), style.font-size, style.font-color
- style.bold, style.italic, style.border-radius

CRITICAL D2 rules:
- Set `direction: down` at the top level AND inside every container/group.
- To force vertical flow, chain tiers with invisible edges: `tier1 -> tier2: "" { style.opacity: 0 }`
- VPCs are containers with nested resource nodes. Do NOT put a VPC-shaped node inside a VPC container.
- Use style.font-size: 20 or larger for node labels. Small text is the #1 readability failure.
- Use style.font-size: 16 for edge labels.
- Container labels should use style.font-size: 24.
- Give containers distinct style.fill colors with low opacity for backgrounds.
- Edge colors: "#3B48CC" (data flow), "#FF9900" (IAM access), "#2ECC71" (DNS), "#95A5A6" (structural).
- Use style.stroke-width: 3 for edges so they're visible.
- All edges must reference node IDs that exist in the D2 code.
- The diagram MUST be taller than it is wide. If the layout goes horizontal, you need more vertical chaining.
- Minimize edge crossings. Order nodes within containers so that edges flow straight down without crossing. \
If two nodes connect to the same target, place them adjacent to each other.

Return ONLY D2 code. No markdown fences. No explanations.
"""

    def __init__(self, bedrock_agent):
        self.agent = bedrock_agent

    def generate(self, plan, feedback=None):
        """Generate D2 code from a layout plan, optionally incorporating feedback."""
        user_msg = f"Layout plan:\n```json\n{json.dumps(plan, indent=2)}\n```"
        if feedback:
            user_msg += f"\n\nPrevious attempt feedback:\n{feedback}\n\nRevise the D2 code to fix these issues."
        user_msg += "\n\nGenerate D2 code now. Return ONLY D2 code, no markdown fences."

        response = self.agent.invoke(self.SYSTEM_PROMPT, user_msg, max_tokens=8192)
        text = response.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1]
        if text.endswith("```"):
            text = text[:-3].strip()
        return text


class JudgeAgent:
    """Evaluates a rendered diagram and provides pass/fail with feedback."""

    SYSTEM_PROMPT = """\
You are an AWS architecture diagram quality judge. You evaluate rendered diagrams \
with deep knowledge of how AWS services connect.

Evaluate on:
1. **Architecture accuracy** - Are resources in the right place? EC2/RDS inside VPCs? \
Static sites showing Route53→CloudFront→S3 flow? No VPC nodes inside VPC containers?
2. **Readability** - Can you read all labels? Font size adequate?
3. **Layout flow** - Does it flow top-to-bottom (DNS→Compute→Data)?
4. **Grouping** - Are application stacks grouped? Are VPC resources inside VPC boundaries?
5. **Edges** - Do connection lines show meaningful data flow? Are they traceable?
6. **Clutter** - Are infrastructure details (CDK lambdas, SGs, subnets) properly collapsed?

Common mistakes to flag:
- VPC node inside a VPC container (redundant)
- EC2 instances outside their VPC container
- Separate "Networking" tier with VPC nodes (wrong — VPCs should wrap resources)
- All nodes in a single horizontal row (layout engine not flowing vertically)
- Text too small to read

Respond with JSON:
{
  "pass": true/false,
  "score": 1-10,
  "feedback": "Specific actionable fixes. Reference node names.",
  "strengths": "What works well."
}

Score 7+ passes. Return ONLY valid JSON.
"""

    def __init__(self, bedrock_agent):
        self.agent = bedrock_agent

    def judge(self, png_bytes, plan_summary=""):
        """Judge a rendered diagram image."""
        user_msg = "Evaluate this AWS architecture diagram."
        if plan_summary:
            user_msg += f"\n\nContext: {plan_summary}"
        user_msg += "\n\nReturn ONLY valid JSON with pass, score, feedback, strengths."

        response = self.agent.invoke(
            self.SYSTEM_PROMPT,
            user_msg,
            max_tokens=2048,
            images=[(png_bytes, "image/png")],
        )

        text = response.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1]
        if text.endswith("```"):
            text = text[:-3].strip()
        return json.loads(text)
