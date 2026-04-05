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
