# I built a tool that maps your AWS account in one command

I join a lot of AWS accounts. New customer, new engagement, same problem: 130-something resources across a dozen service categories, no documentation, no diagram, and I need to understand the architecture by end of day.

So I built a thing. One command:

```bash
cartographer scan --role-arn arn:aws:iam::123456789012:role/ReadOnlyAccess --agentic
```

It assumes a read-only role, scans every service in the account, detects architecture patterns, and generates a diagram using three AI agents that argue with each other until the output is good. Five days, first commit to working tool.


## Day 1: the scanner

The core idea is boring. Assume an IAM role via STS, iterate over every enabled region, call boto3 APIs for each service. Six scanner modules: compute, storage, networking, messaging, security, monitoring. Each one discovers resources and dumps them into a unified inventory format.

The part that actually took time was relationship resolution. I didn't want to guess. If the tool says an EC2 instance talks to a DynamoDB table, that relationship better come from an actual IAM policy or security group rule. Not from "they're in the same VPC so probably."

So the scanner parses IAM trust policies, inline policies, resource-based policies, security group rules. Every relationship in the output is backed by a real API field. Guessed relationships produce misleading diagrams. Real ones produce useful ones.

By end of day I had a CLI that could scan an account and spit out an inventory JSON, a markdown report, and a basic architecture diagram. The diagram used the `diagrams` Python library, which wraps Graphviz.

The diagram was terrible.


## The Graphviz problem

Graphviz is a generic graph layout engine. It doesn't know that VPCs contain EC2 instances, or that Route53 sits at the top of a request flow, or that data stores belong at the bottom. It sees nodes and edges and tries to minimize crossings.

The result was a flat horizontal strip. 4100 pixels wide, 576 tall. Everything on one line. I tried `rankdir=TB`, invisible edges for ordering, subgraphs for tiers. Every Graphviz trick I could find online. Still flat.

I spent way too long on this before admitting the tool wasn't built for what I needed.


## Finding D2

I looked at six alternatives: D2, Mermaid, PlantUML, Draw.io, Pyvis, Structurizr.

D2 won. Its dagre layout engine handles hierarchical layouts and containers natively, which is the whole game for AWS diagrams. VPCs are containers. Subnets go inside VPCs. EC2 goes inside subnets. Dagre gets this. D2 output is also just text, a `.d2` file is readable code, which means an AI agent can write it, read the error, and fix it. And it renders to SVG with a single CLI call. No Playwright, no headless Chrome.


## Three agents arguing about a diagram

I'd planned to have one agent generate the diagram. Then I realized: diagram layout is subjective. An agent can produce valid D2 syntax that renders fine and still looks like garbage. You can't validate layout quality with code.

But you can show it to another agent and ask "does this look right?"

So I built three, all running Claude on Amazon Bedrock.

The Planner takes the inventory JSON and a list of detected patterns, then outputs a layout plan: which resources go in which tiers, how to group them, which edges to draw. Its system prompt includes 15 AWS architecture patterns so it knows Route53 -> CloudFront -> S3 is a static site, ALB -> ECS -> RDS is a container workload, and so on.

The Generator takes that plan and writes D2 code. It knows shape conventions (hexagons for compute, cylinders for data stores), the color scheme per service category, and the readability rules (fonts above 20pt, vertical flow, minimal crossings).

The Judge takes the rendered PNG and scores it 1 through 10 across six dimensions. If it's below 7, the Judge writes specific feedback and sends it back to the Generator for another pass. Up to five iterations.

The Judge is multimodal. It literally looks at the picture. I kept waiting for this to not work and it just... kept working.


## Pattern detection before prompting

Before the Planner sees the inventory, a regular Python function scans it for known patterns. CloudFormation stacks (from tags), VPC membership, static site flows (Route53 CNAME -> CloudFront -> S3 origin), CDK infrastructure Lambdas, API Gateway backends, container workloads, messaging patterns.

I built this because the Planner is an LLM and it will hallucinate relationships that don't exist. Pattern detection feeds verified facts into the planning step and grounds it. I have detectors for 15+ architecture types, each one outputting structured data the Planner can use directly. Deterministic analysis going in, LLM reasoning on top. Way better than either alone.


## Model selection is the real lever

I tested with Haiku first. Fast, cheap. The Judge scored it 2 out of 10. Then 3 out of 10 after feedback. VPCs nested inside other VPCs. Unreadable labels. Broken D2 syntax. Haiku doesn't have the reasoning to know that EC2 belongs inside a VPC container or that a static site should flow top to bottom from DNS to CDN to origin.

Ran the same pipeline with Opus. 7 out of 10, first try. Proper vertical flow, VPCs correctly wrapping their resources, Route53 -> CloudFront -> S3 as a clean chain. The Judge praised the layout before I'd even touched the prompts.

I spent hours on prompt engineering that moved scores by maybe a point. Swapping the model moved it by five. Draw your own conclusions.


## The audit engine

Scanning and diagramming are the fun parts. This is the useful one.

66 checks across the six Well-Architected pillars. Each check is a YAML definition, not hardcoded Python. Want to add a check? Write a YAML block.

The checks use typed conditions: `field_equals`, `field_absent`, `field_regex`, `cross_ref`, `iam_full_admin`, and a few others. Each has a severity level and maps to compliance frameworks like CIS AWS 3.0, PCI-DSS, SOC 2.

I ran it against my own account. 6 critical issues (no CloudTrail, overly permissive IAM roles, S3 buckets with public access), 63 warnings, 45 informational findings. Some I knew about and hadn't fixed. A few I genuinely didn't know about, which is the kind of thing that makes you go stare at the IAM console for a while.


## What the bugs taught me

The agentic pipeline was working end to end by evening of day 4. The path there was dumb.

First, Bedrock permissions. Enabling model access in the console isn't enough. The IAM principal also needs an explicit `bedrock:InvokeModel` policy. Nobody tells you this. Sonnet then returned a Marketplace subscription error, so I fell back to Haiku while sorting out access. Then D2 rendering: D2 can output PNG via Playwright (headless Chrome), but that's a heavy dependency for a scanning tool. Switched to SVG and `rsvg-convert` for PNG when the Judge needed it.

The funniest one was remote icons. D2 supports embedding images in nodes, so I pointed them at AWS Architecture Icon URLs. Every single one returned 403. Switched to colored shapes with labels. Honestly looks better anyway.

Image size bit me too. Bedrock caps image input and a full architecture SVG rendered to PNG was blowing past 8000 pixels. Resize before sending to the Judge, full resolution for the actual output. Then horizontal sprawl, the Generator kept producing wide shallow diagrams instead of vertical flows. Invisible chaining edges and `direction: down` in container blocks eventually fixed it. Pure trial and error, that one.


## Five days

The final tool scans 75+ AWS services, resolves relationships from actual IAM policies and security group rules, runs 66 Well-Architected checks, and generates an architecture diagram through a three-agent loop. 108 tests, all moto-mocked. CDK stack if you want to run it on a schedule.

If you'd asked me at the start what the hardest part would be, I'd have said scanning or maybe relationship resolution. It was layout. Making a diagram that a person can look at and actually understand. Putting the right things in the right places. Not producing spaghetti. That's where the AI agents earned their keep, and I did not expect that going in.

Code's at [github.com/blowenstein0/aws-cartographer](https://github.com/blowenstein0/aws-cartographer).
