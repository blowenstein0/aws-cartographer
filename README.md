# AWS Cartographer

Scans an AWS account for all services in use and generates architecture diagrams and documentation.

Built for forward-deployed engineers who need to quickly understand a new AWS environment, and for maintainers who want to track drift and new usage patterns.

## Quick Start

```bash
pip install -e .

# Scan an account by assuming a role
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess

# Output goes to ./output/ by default
ls output/
#   architecture.png    - Visual architecture diagram
#   report.md           - Detailed documentation
#   inventory.json      - Raw scan data
```

## What It Scans

| Category | Services |
|----------|----------|
| Compute | EC2, Lambda, ECS, EKS, Fargate, Batch |
| Storage | S3, DynamoDB, RDS, ElastiCache, EFS, Redshift |
| Networking | VPC, ELB/ALB/NLB, CloudFront, Route 53, API Gateway, NAT Gateway |
| Messaging | SQS, SNS, EventBridge, Step Functions, Kinesis |
| Security | IAM (roles/policies), KMS, Secrets Manager, WAF, ACM |
| Monitoring | CloudWatch (alarms/dashboards), CloudTrail |

## How It Works

1. **Assume Role** -- You provide an IAM role ARN with read-only access to the target account
2. **Scan** -- Cartographer calls boto3 APIs across all supported services to discover resources
3. **Analyze** -- Relationships between resources are inferred (e.g., EC2 -> ALB, Lambda -> DynamoDB)
4. **Diagram** -- Architecture diagram is generated (static or AI-powered)
5. **Document** -- A markdown report is generated with inventory, relationships, and observations
6. **Bundle** -- All outputs are zipped into a single file

## Sample Output

Running `cartographer scan` produces four files in `./output/`. Here's what each one looks like.

### architecture.svg

The `--agentic` flag generates diagrams using a planner/generator/judge loop. Here's a sample for a typical web application account:

![Sample architecture diagram](docs/sample-architecture.svg)

Resources are color-coded by category: orange for compute, blue for storage/databases, purple for networking, pink for messaging, and red for security. VPCs render as containers with their resources nested inside.

### report.md

```markdown
# AWS Architecture Report

**Account:** 123456789012
**Scanned:** 2025-04-11T14:32:08
**Regions:** us-east-1, us-west-2

---

## Summary
| Category | Service | Count |
|----------|---------|-------|
| Compute | Ec2 Instances | 4 |
| Compute | Lambda Functions | 12 |
| Storage & Database | S3 Buckets | 8 |
| Storage & Database | Rds Instances | 2 |
| Networking | Vpcs | 2 |
| Networking | Load Balancers | 1 |
| Security | Iam Roles | 15 |
| Security | Security Groups | 9 |
| Monitoring | Cloudwatch Alarms | 3 |

**Total resources discovered: 56**

---

## Compute
### Ec2 Instances
- **web-server-01** (us-east-1)
  - instance_type: t3.medium
  - state: running
  - vpc_id: vpc-0a1b2c3d
  - public_ip: 52.14.83.22
  - iam_role: arn:aws:iam::123456789012:instance-profile/web-role

- **api-server-01** (us-east-1)
  - instance_type: c5.large
  - state: running
  - vpc_id: vpc-0a1b2c3d
  - iam_role: arn:aws:iam::123456789012:instance-profile/api-role

...

## Relationships
| Source | Target | Type |
|--------|--------|------|
| i-0a1b2c3d4e5f | sg-0abc1234 | member_of_security_group |
| i-0a1b2c3d4e5f | subnet-0aaa1111 | in_subnet |
| arn:aws:lambda:...:process-orders | arn:aws:dynamodb:...:orders | iam_allowed_access |
| arn:aws:elasticloadbalancing:...:app/web-alb | i-0a1b2c3d4e5f | routes_to |

## Observations
- 2 EC2 instance(s) have public IPs: web-server-01, api-server-01
- 1 internet-facing load balancer(s) detected
- 3 Lambda function(s) not configured with VPC
- 1 RDS instance(s) in single-AZ deployment: analytics-db
```

### action_items.md

```markdown
# Well-Architected Audit Report

**Account:** 123456789012
**Scanned:** 2025-04-11T14:32:08
**Total findings:** 18

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 3 |
| WARNING  | 9 |
| INFO     | 6 |

| Pillar | Critical | Warning | Info |
|--------|----------|---------|------|
| Security | 2 | 5 | 1 |
| Reliability | 1 | 2 | 2 |
| Performance | 0 | 1 | 2 |
| Cost | 0 | 1 | 1 |
| Operational Excellence | 0 | 0 | 0 |
| Sustainability | 0 | 0 | 0 |

---

## Action Items

### CRITICAL

#### Security group allows SSH from 0.0.0.0/0 `[cis-aws-3.0/5.2, pci-dss/1.3.1]`

**Restrict SSH access to known CIDR ranges. Open SSH to the internet is a common attack vector.**

| Resource | Name | Region |
|----------|------|--------|
| sg-0abc1234 | web-sg | us-east-1 |
| sg-0def5678 | debug-sg | us-east-1 |

#### CloudTrail not enabled in all regions `[cis-aws-3.0/3.1, soc2/CC7.2]`

**Enable CloudTrail in all regions to ensure complete audit logging.**

| Resource | Name | Region |
|----------|------|--------|
| 123456789012 | account | global |

### WARNING

#### S3 bucket versioning disabled `[cis-aws-3.0/2.1.3]`

**Enable versioning to protect against accidental deletion and support recovery.**

| Resource | Name | Region |
|----------|------|--------|
| logs-bucket-prod | logs-bucket-prod | us-east-1 |
| temp-uploads | temp-uploads | us-east-1 |
| ... and 1 more | | |
```

### inventory.json

```json
{
  "account_id": "123456789012",
  "scan_timestamp": "2025-04-11T14:32:08.000000",
  "regions_scanned": ["us-east-1", "us-west-2"],
  "services": {
    "ec2_instances": [
      {
        "id": "i-0a1b2c3d4e5f",
        "type": "ec2_instance",
        "region": "us-east-1",
        "name": "web-server-01",
        "instance_type": "t3.medium",
        "state": "running",
        "vpc_id": "vpc-0a1b2c3d",
        "subnet_id": "subnet-0aaa1111",
        "security_groups": ["sg-0abc1234"],
        "public_ip": "52.14.83.22",
        "private_ip": "10.0.1.100",
        "tags": { "Environment": "prod" }
      }
    ],
    "lambda_functions": [
      {
        "id": "process-orders",
        "type": "lambda_function",
        "region": "us-east-1",
        "name": "process-orders",
        "runtime": "python3.12",
        "memory": 512,
        "timeout": 60,
        "role": "arn:aws:iam::123456789012:role/lambda-orders-role"
      }
    ],
    "s3_buckets": [
      {
        "id": "app-assets-prod",
        "name": "app-assets-prod",
        "region": "us-east-1",
        "public_access_blocked": true,
        "encryption": "AES256",
        "versioning": "Enabled"
      }
    ]
  },
  "relationships": [
    {
      "source": "i-0a1b2c3d4e5f",
      "target": "sg-0abc1234",
      "type": "member_of_security_group"
    },
    {
      "source": "process-orders",
      "target": "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
      "type": "iam_allowed_access"
    }
  ]
}
```

## Installation

```bash
git clone https://github.com/blowenstein0/aws-cartographer.git
cd aws-cartographer
uv sync            # or: pip install -e .

# Graphviz is required for standard diagram generation
# macOS: brew install graphviz
# Ubuntu: apt-get install graphviz
# Amazon Linux: yum install graphviz

# D2 is required for AI-powered diagram generation (--agentic)
curl -fsSL https://d2lang.com/install.sh | sh
```

## Usage

```bash
# Basic scan (standard diagram)
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess

# AI-powered diagram generation (uses Bedrock Claude)
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --agentic

# Scan specific region
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --region us-east-1

# Custom output directory
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --output ./my-scan

# JSON output only (skip diagram generation)
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --json-only

# Compare with a previous scan to detect drift
cartographer diff --baseline ./output/inventory.json --current ./new-scan/inventory.json
```

### AI-Powered Diagrams (`--agentic`)

The `--agentic` flag uses a three-agent loop powered by Claude on Amazon Bedrock:

1. **Planner** -- Analyzes the inventory and decides how to tier, group, and collapse resources into a readable layout
2. **Generator** -- Produces D2 diagram code from the plan, using AWS icons and labeled edges
3. **Judge** -- Evaluates the rendered diagram for readability, spacing, and clarity. If the score is below 7/10, it sends feedback to the generator for revision (up to 3 iterations)

This produces significantly better diagrams than the static generator, especially for complex accounts with many cross-service relationships.

The pipeline also runs pattern detection before planning — it identifies static site patterns (Route53 → CloudFront → S3), groups resources by CloudFormation stack, maps VPC membership, and collapses CDK infrastructure Lambdas. These hints guide the planner toward architecturally accurate layouts.

Options:
- `--bedrock-region` -- AWS region for Bedrock API calls (default: us-east-1)
- `--bedrock-model` -- Bedrock model ID (default: us.anthropic.claude-haiku-4-5-20251001-v1:0)

**Model recommendations** (in order of diagram quality):

| Model | Quality | Speed | Cost |
|-------|---------|-------|------|
| Claude Opus 4 | Best — understands AWS architecture deeply | Slow | $$$ |
| Claude Sonnet 4 | Great — good architectural reasoning | Medium | $$ |
| Claude Haiku 4.5 | Acceptable — may need more iterations | Fast | $ |

For best results, use Sonnet or Opus:
```bash
cartographer scan --role-arn ... --agentic --bedrock-model us.anthropic.claude-sonnet-4-20250514-v1:0
```

## IAM Permissions

### Scanner Role

The assumed role needs read-only access. The AWS managed policy `ReadOnlyAccess` works, or you can use a scoped-down policy. See [docs/iam-policy.json](docs/iam-policy.json) for the minimum required permissions.

### Bedrock Permissions (for `--agentic` mode)

The IAM principal running the scan (instance role, SSO session, etc.) needs Bedrock invoke access. Add this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "bedrock:InvokeModel",
      "Resource": [
        "arn:aws:bedrock:*::foundation-model/anthropic.*",
        "arn:aws:bedrock:*:*:inference-profile/us.anthropic.*"
      ]
    }
  ]
}
```

**Setup steps:**
1. Add the IAM policy above to the principal running the scan (instance role, SSO session, etc.)
2. Enable Claude model access in the [Bedrock console](https://console.aws.amazon.com/bedrock/) → Model access → Request access to Anthropic Claude models

If Bedrock is not available in the target account, the default mode (without `--agentic`) uses the `diagrams` library with Graphviz locally — no Bedrock permissions needed.

## CDK Infrastructure (Optional)

Deploy a scheduled scanner that runs in your account and stores results in S3:

```bash
cd infra
pip install -r requirements.txt
cdk deploy
```

This deploys:
- A Lambda function that runs the scan on a schedule (default: weekly)
- S3 bucket for storing scan results and diagrams
- EventBridge rule for scheduling
- SNS topic for notifications when new scans complete

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
