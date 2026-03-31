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
4. **Diagram** -- An architecture diagram is generated using the `diagrams` library
5. **Document** -- A markdown report is generated with inventory, relationships, and observations

## Installation

```bash
git clone https://github.com/blowenstein0/aws-cartographer.git
cd aws-cartographer
pip install -e .

# Graphviz is required for diagram generation
# macOS: brew install graphviz
# Ubuntu: apt-get install graphviz
# Amazon Linux: yum install graphviz
```

## Usage

```bash
# Basic scan
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess

# Scan specific region (default: all enabled regions)
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --region us-east-1

# Custom output directory
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --output ./my-scan

# JSON output only (skip diagram generation)
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --json-only

# Compare with a previous scan to detect drift
cartographer diff --baseline ./output/inventory.json --current ./new-scan/inventory.json
```

## IAM Permissions

The assumed role needs read-only access. The AWS managed policy `ReadOnlyAccess` works, or you can use a scoped-down policy. See [docs/iam-policy.json](docs/iam-policy.json) for the minimum required permissions.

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
