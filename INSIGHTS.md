# AWS Cartographer — Project Insights Report

**Generated:** 2026-04-05
**Repo:** github.com/blowenstein0/aws-cartographer

---

## What We Built

AWS Cartographer scans an AWS account and generates architecture diagrams, documentation, and a Well-Architected audit — all from a single CLI command. The final version uses an agentic AI loop where three Claude agents collaborate to produce the diagram: a Planner that understands AWS architecture patterns, a Generator that writes D2 diagram code, and a Judge that evaluates the rendered output and sends feedback for revision.

---

## Project Stats

| Metric | Value |
|--------|-------|
| Total Python LOC | 3,667 (application) + 771 (tests) |
| Commits | 9 (including initial + merge) |
| Time span | Mar 31 – Apr 5, 2026 (5 days) |
| Test count | 42 passing |
| Scanner modules | 6 (compute, storage, networking, messaging, security, monitoring) |
| AWS services scanned | 75+ |
| Well-Architected checks | 66 across 6 pillars |
| Architecture patterns detected | 15+ |
| PR count | 1 (feat/agentic-diagrams) |

### Lines of Code by Module

| Module | LOC | Purpose |
|--------|-----|---------|
| agents.py | 659 | Bedrock agent classes + pattern detection |
| wellarchitected.py | 472 | Audit engine with YAML check evaluation |
| scanner.py | 301 | Core scanner + relationship resolver |
| networking scanner | 299 | VPC, ALB, CloudFront, Route53, API Gateway |
| cli.py | 286 | Click CLI with scan, diff, audit commands |
| diagram.py | 271 | Static diagram generator (diagrams lib) |
| security scanner | 256 | IAM, KMS, Secrets Manager, WAF, ACM, SGs |
| storage scanner | 249 | S3, DynamoDB, RDS, ElastiCache, EFS |
| report.py | 203 | Jinja2 markdown report generator |
| compute scanner | 194 | EC2, Lambda, ECS, EKS, Batch |
| d2_diagram.py | 189 | Agentic D2 diagram pipeline |
| messaging scanner | 160 | SQS, SNS, EventBridge, Step Functions |
| monitoring scanner | 105 | CloudWatch, CloudTrail |

### Well-Architected Check Distribution

| Pillar | Checks |
|--------|--------|
| Security | 23 |
| Reliability | 11 |
| Cost | 10 |
| Operational Excellence | 9 |
| Performance | 8 |
| Sustainability | 5 |

---

## Build Timeline

### Day 1 — Mar 31: Foundation
- Initial scaffolding: CLI (Click), scanner framework, diagram generator (diagrams lib), CDK infra
- 6 scanner modules covering compute, storage, networking, messaging, security, monitoring
- Report generator with Jinja2 templates
- Lambda handler + CDK stack for scheduled scanning

### Day 2 — Apr 1-2: Depth
- Replaced guessed relationships with real IAM policy analysis + security group rule resolution
- Built Well-Architected audit engine: 65 YAML-driven checks, 6 pillars, framework tag mapping (CIS, PCI-DSS, HIPAA, SOC2)
- Expanded to 75+ AWS services across 11 scanner modules (added analytics, application, developer, ML scanners)
- 153 tests added with moto-based AWS mocking

### Day 3 — Apr 4: Polish
- Migrated from setup.py to pyproject.toml with uv package manager
- Restructured diagram into tiered layout (Edge/DNS → Compute → Data)
- Fixed report formatting (each attribute on its own line)
- Added zip bundling of output files
- Added node registration under multiple keys (id, arn, domain) so relationship edges resolve

### Day 4 — Apr 5: Agentic Diagrams (this session)
- Researched diagram generation options (D2, Mermaid, PlantUML, Draw.io, Pyvis)
- Chose D2 for layout quality + dagre engine
- Built 3-agent pipeline: Planner → Generator → Judge with feedback loop
- Pattern detection for 15+ AWS architecture patterns
- Iterated through multiple issues:
  - Bedrock permissions (Marketplace subscription, model access)
  - D2 rendering (Playwright dependency → switched to SVG + rsvg-convert)
  - Remote icon URLs returning 403 → switched to colored shapes
  - Image too large for Bedrock judge (>8000px) → resize for judge, full-res for output
  - Horizontal sprawl → vertical enforcement with invisible chaining edges
  - VPC-inside-VPC bug → explicit planner rules
- Model comparison: Haiku scored 2-3/10, Opus scored 7/10 on first try

---

## Agentic Diagram Pipeline — How It Works

```
Inventory JSON
     │
     ▼
┌─────────────────┐
│ Pattern Detector │ ← Identifies static sites, container workloads,
│                  │   API patterns, messaging, data pipelines, etc.
└────────┬────────┘
         │ patterns + hints
         ▼
┌─────────────────┐
│ Planner Agent   │ ← AWS solutions architect prompt with 15+ patterns
│ (Claude/Bedrock)│   Outputs JSON layout plan: tiers, groups, edges
└────────┬────────┘
         │ plan
         ▼
┌─────────────────┐     ┌─────────────────┐
│ Generator Agent │────→│ D2 CLI (dagre)  │
│ (Claude/Bedrock)│     │ Renders SVG/PNG │
└────────┬────────┘     └────────┬────────┘
         │                       │ rendered image
         │ feedback              ▼
         │              ┌─────────────────┐
         └──────────────│ Judge Agent     │
                        │ (Claude/Bedrock)│
                        │ Score 1-10      │
                        └─────────────────┘
                          │ pass (≥7) or fail
                          ▼
                    Output: SVG + PNG
```

### Key Design Decisions

1. **Why D2 over diagrams library?** Graphviz (used by `diagrams`) treats everything as a generic DAG. D2's dagre engine handles hierarchical layouts and containers better. Text-based output means AI agents can iterate on the code.

2. **Why Bedrock over Anthropic API?** The tool runs in 3rd-party AWS accounts where outbound internet to api.anthropic.com may be blocked. Bedrock is VPC-native.

3. **Why a Judge agent?** Layout quality is subjective and hard to encode as rules. Claude is multimodal — the judge literally looks at the rendered PNG and critiques it. Each iteration costs pennies.

4. **Why pattern detection before planning?** The planner is an LLM — it can hallucinate relationships or miss patterns. Deterministic pattern detection (Python code) feeds verified facts into the planner, grounding its decisions.

---

## Model Comparison for Diagram Generation

| Model | Score | Iterations | Key Issues |
|-------|-------|------------|------------|
| Claude Haiku 4.5 | 2-3/10 | 3 (max) | Flat horizontal layout, VPC inside VPC, unreadable labels, invalid D2 syntax |
| Claude Opus 4.6 | 7/10 | 1 | Proper vertical flow, VPC containment, static site patterns, meaningful edges |

The difference was dramatic. Haiku doesn't have the architectural reasoning to know that EC2 belongs inside a VPC container, or that Route53→CloudFront→S3 is a static site pattern. Opus understood these immediately.

---

## Live Scan Results (Account 230345070987)

### Resources Discovered
- 133 resources across 17 service categories
- 2 EC2 instances (HnMonitor t4g.nano, DevDesktop t4g.medium)
- 7 Lambda functions (2 application, 5 CDK infrastructure)
- 9 S3 buckets
- 4 DynamoDB tables (hn-digest-*)
- 3 VPCs, 8 subnets, 2 CloudFront distributions, 5 Route53 zones
- 26 IAM roles, 1 secret, 1 WAF ACL, 2 ACM certs

### Audit Findings
- **6 critical:** No CloudTrail, admin access roles, S3 public access
- **63 warnings:** No VPC flow logs, no CloudWatch alarms, missing PITR on DynamoDB, deprecated Lambda runtimes, public IPs on EC2
- **45 info:** Missing lifecycle rules, no access logging, x86 Lambda functions

### Architecture Patterns Detected
1. **Static sites:** bradlowenstein.com → CloudFront → S3, zipperdatacoconsulting.com → CloudFront → S3
2. **CloudFormation stacks:** HnMonitorStack, DevDesktopStack, BradPersonalSiteStack, ConsultingSiteStack
3. **CDK infrastructure:** 5 auto-generated Lambdas (collapsed to single node)
4. **Messaging:** SNS topic for email alerts
5. **WAF:** 1 web ACL protecting CloudFront

---

## Session Log — Agentic Diagram Development

### Attempt 1: diagrams library improvements
- Restructured into tiered layout (Edge/DNS → Compute → Data) with VPC sub-clusters
- Problem: Graphviz dot engine still produced flat horizontal strips (4109x576 px)
- Tried TB direction, LR direction, ortho splines — all produced linear layouts
- Conclusion: diagrams library fundamentally limited by Graphviz

### Attempt 2: Research phase
- Evaluated D2, Mermaid, PlantUML, Draw.io, Pyvis, Structurizr
- D2 won on layout quality (dagre/ELK/TALA engines), AWS icon support, text-based output
- Draw.io runner-up for editable output

### Attempt 3: Agentic pipeline with Haiku
- Planner worked (5 tiers, 7 edges)
- Generator hit Bedrock AccessDenied — needed model access enabled
- Switched models: Sonnet → Opus (Marketplace error) → Haiku (worked)
- D2 render failed — Playwright dependency for PNG, switched to SVG output
- Remote icon URLs returned 403 — switched to colored shapes
- Haiku produced valid D2 but poor layout: flat, VPC-in-VPC, tiny text
- Judge scored 2/10, 3/10 across iterations
- Full pipeline working end-to-end but output quality insufficient

### Attempt 4: Opus 4.6
- Enabled Opus in Bedrock console
- Score 7/10 on first iteration — proper vertical flow, VPC containment, meaningful edges
- Judge praised: "Route53→CloudFront→S3 flow correctly represented, VPC containers properly wrap EC2"

### Attempt 5: Expanded patterns + prompts
- Added 15+ AWS architecture patterns to planner prompt
- Built pattern detection for API Gateway, ECS/EKS, SQS/SNS, Step Functions, Kinesis, RDS replicas, ElastiCache, Secrets Manager, KMS, CloudTrail, WAF, S3 events
- First run with expanded prompts: 7 tiers, 18 edges — too much for generator, scored 4/10
- Added vertical enforcement (invisible chaining edges, `direction: down` in containers)
- Increased max iterations from 3 to 5
- Added edge crossing minimization rule
- Final run: 8 tiers, 23 edges, score 7/10 first iteration

---

## Tools & Dependencies

| Tool | Purpose |
|------|---------|
| Python 3.9 | Runtime |
| uv | Package manager (replaced pip + setup.py) |
| boto3 | AWS API calls (scanning + Bedrock) |
| click | CLI framework |
| rich | Terminal formatting |
| diagrams | Static diagram generation (Graphviz-based, fallback mode) |
| graphviz | System dependency for diagrams library |
| D2 v0.7.1 | Diagram rendering (dagre layout engine) |
| rsvg-convert | SVG → PNG conversion at native resolution |
| Jinja2 | Report template rendering |
| PyYAML | Well-Architected check definitions |
| moto | AWS mocking for tests |
| pytest | Test runner |
| Amazon Bedrock | Claude API for agentic diagram generation |

---

## Blog Post Outline

1. **The problem** — You join a new AWS account. There are 133 resources across 17 categories. No documentation. No architecture diagram. You need to understand it in an afternoon.

2. **The tool** — One command: `cartographer scan --role-arn ... --agentic`. It assumes a read-only role, scans everything, detects patterns, and generates an architecture diagram using AI.

3. **How the scanning works** — boto3 calls across 75+ services. IAM policy analysis to resolve real relationships (not guesses). Security group rules to map network paths.

4. **The static diagram attempt** — Started with the `diagrams` Python library (Graphviz). Produced flat horizontal strips. Tried every Graphviz trick. Fundamentally limited by a generic graph layout engine.

5. **The pivot to D2** — Researched alternatives. D2's dagre engine handles hierarchical layouts and containers. Text-based output means AI can iterate on the code.

6. **The agentic approach** — Three agents: Planner (AWS architect), Generator (D2 coder), Judge (visual critic). Pattern detection grounds the planner with verified facts. The judge literally looks at the rendered PNG.

7. **Model matters** — Haiku scored 2/10. Put VPCs inside VPCs. Opus scored 7/10 on the first try. Knew that EC2 belongs inside a VPC container, that Route53→CloudFront→S3 is a static site. Architectural reasoning requires a capable model.

8. **The Well-Architected audit** — 66 checks across 6 pillars. Found 6 critical issues in the test account (no CloudTrail, admin access roles, public S3 buckets). Maps to CIS, PCI-DSS, HIPAA frameworks.

9. **What I learned** — Layout is a harder problem than scanning. AI judges are surprisingly good at visual evaluation. Pattern detection + LLM planning is stronger than either alone. The model you choose matters more than prompt engineering.
