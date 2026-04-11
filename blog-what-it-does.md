# AWS Cartographer: scan an account, get a diagram

You join a new AWS account. There are 130 resources across a dozen categories. No documentation. No architecture diagram. Someone says "just poke around the console." You open the VPC dashboard and there are three VPCs, eight subnets, and a bunch of security groups with names like "launch-wizard-3."

This is the tool I wanted.

```bash
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess
```

Give it a read-only IAM role. It scans the account. You get back four files: an architecture diagram, a markdown report, a JSON inventory, and an action items list with Well-Architected audit findings. Takes a few minutes.


## What it scans

Six categories, 75+ services:

- Compute: EC2, Lambda, ECS, EKS, Fargate, Batch
- Storage: S3, DynamoDB, RDS, ElastiCache, EFS, Redshift
- Networking: VPC, ALB/NLB, CloudFront, Route 53, API Gateway, NAT Gateway
- Messaging: SQS, SNS, EventBridge, Step Functions, Kinesis
- Security: IAM roles and policies, KMS, Secrets Manager, WAF, ACM
- Monitoring: CloudWatch alarms and dashboards, CloudTrail

It scans every enabled region. If a service exists in us-east-1 and eu-west-1, you see both.


## Relationships are real, not guessed

A lot of tools draw lines between resources based on proximity or naming conventions. Cartographer doesn't. Every relationship comes from actual AWS API data.

EC2 to security group? That's from the instance's `SecurityGroups` field. Lambda to DynamoDB? That's from the Lambda execution role's IAM policy. Load balancer to target? That's from the target group registration. If the tool draws a line, there's an API field behind it.

This makes the diagrams trustworthy. When you see a connection, it's there. When you don't, it's not.


## The diagram

The default diagram uses the `diagrams` library with Graphviz. It works, it's fine, it gets the resources on screen.

The better option is `--agentic`:

```bash
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --agentic
```

This runs three Claude agents on Amazon Bedrock. A Planner that decides how to lay out the architecture (tiers, groups, edges). A Generator that writes D2 diagram code from the plan. A Judge that looks at the rendered diagram and scores it. If the score is below 7 out of 10, the Judge sends feedback and the Generator tries again. Up to five iterations.

The agentic mode produces better diagrams for complex accounts. It understands that Route53 -> CloudFront -> S3 is a static site and should flow top to bottom. It groups resources by VPC and CloudFormation stack. It collapses CDK infrastructure Lambdas into a single node so they don't clutter the diagram.

You need Bedrock access and a Claude model enabled for this. Opus gives the best results, Haiku is fastest and cheapest. The README has the IAM policy you need.


## The audit

Cartographer runs 66 Well-Architected checks across all six pillars: security, reliability, performance, cost, operational excellence, sustainability.

Each check is defined in YAML with typed conditions. `field_equals`, `field_absent`, `cross_ref`, `iam_full_admin`, and others. Findings map to compliance frameworks (CIS AWS 3.0, PCI-DSS, SOC 2, HIPAA) and come with severity levels.

On my own account it found 6 critical issues I should have fixed months ago, including no CloudTrail logging and a couple of IAM roles with more access than they needed. Also 63 warnings and 45 informational items. The output is an `action_items.md` you can hand to someone and say "start here."


## Running it on a schedule

There's a CDK stack in the repo. Deploy it and you get a Lambda function triggered by EventBridge on a weekly schedule. Scan results go to S3. SNS notification when a new scan completes. You can diff two scans to see what changed.

```bash
cd infra
cdk deploy
```


## Output

You get four files in `./output/`:

- `architecture.png` (or `.svg` in agentic mode) - the diagram
- `report.md` - full inventory with resource details, relationships, observations
- `inventory.json` - raw scan data, machine readable
- `action_items.md` - audit findings sorted by severity
- `cartographer-output.zip` - all of the above bundled

The JSON is useful if you want to build your own tooling on top. The markdown report is useful for handing to a person. The diagram goes in the wiki or the slide deck.


## Getting started

```bash
git clone https://github.com/blowenstein0/aws-cartographer.git
cd aws-cartographer
uv sync  # or pip install -e .

# graphviz is required for standard diagrams
# macOS: brew install graphviz
# Ubuntu: apt-get install graphviz

# d2 is required for agentic diagrams
curl -fsSL https://d2lang.com/install.sh | sh

# scan
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess
```

The assumed role needs read-only access. The AWS managed `ReadOnlyAccess` policy works, or you can scope it down. The README has the minimum IAM policy.

Code's at [github.com/blowenstein0/aws-cartographer](https://github.com/blowenstein0/aws-cartographer).
