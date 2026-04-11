# I'm coding again and it's because I stopped coding

I run a data warehousing and GenAI team at AWS. I haven't written production code day to day in a while. My job is architecture, strategy, customer problems. I still think in systems. I just stopped being the one typing them out.

Then I started using Claude Code and something weird happened. I built a real tool in five days. Not a prototype. Not a demo. A CLI that scans AWS accounts, generates architecture diagrams, and runs Well-Architected audits. 3,600 lines of application code, 108 tests, CDK deployment stack.

I didn't learn D2. I didn't debug Graphviz. I didn't read the moto docs. I decided what the architecture should be and described it.


## How it actually works

I think in terms of systems. What should this component do, what should it talk to, how should the data flow. That hasn't changed. What changed is I no longer have to also be the person who figures out the D2 syntax for a container node with a nested shape, or why boto3 is returning a KeyError on a field that should exist, or how to mock a Bedrock API call in pytest.

I'd say something like "the diagram generator should use a planner/generator/judge loop, where the judge is multimodal and scores the rendered PNG." Claude would build it. If something broke, I'd describe the problem, Claude would fix it. I never opened the D2 documentation. I don't know D2. The tool generates D2 and it works.

When the Graphviz diagrams came out flat and unreadable, I didn't troubleshoot Graphviz. I said "this layout approach isn't working, research alternatives to Graphviz that handle hierarchical AWS architecture diagrams better." Claude came back with D2, explained why, and I said go.

When Haiku produced bad diagrams and Opus produced good ones, I didn't dig into prompt engineering. I said "the model matters more than the prompt here, make model selection configurable and default to Haiku but recommend Opus in the README."


## What Claude actually needs from me

Direction. Not code review, not syntax help, not implementation details. Direction.

"Build six scanner modules, one per service category. Each scanner should use a base class with a safe_call wrapper that handles auth errors gracefully."

"The relationship resolution should only use real data. Parse IAM policies and security group rules. Don't infer relationships from co-location."

"Add a Well-Architected audit engine. Make the checks YAML-driven so you can add new ones without writing Python. Map each check to compliance frameworks."

These are architecture decisions. I made them because I know AWS and I know what forward-deployed engineers need when they join a new account. Claude made them real because it can hold the whole codebase in context and write correct Python faster than I can.


## The part I didn't expect

I'm having fun. Like, actual fun. The kind I had when I first learned to code and everything felt like building with Legos.

I used to sit down to code and immediately get stuck on some dependency version issue or some API that changed since the last time I used it. The gap between the idea in my head and the working thing on screen was full of friction. Boring friction. Not the interesting kind of problem solving, just yak-shaving.

That friction is mostly gone now. I think about what I want, I describe it, it exists. When it doesn't work, I describe what's wrong, it gets fixed. I'm operating at the architecture level, which is where I'm most useful, and the tool handles the translation to working code.

I built more in these five days than I would have in a month doing it the old way. And I'm not exaggerating. I would have bailed on the diagram generation entirely. I would not have learned D2. I would have shipped the ugly Graphviz output and moved on. Instead I have three AI agents collaborating on layout quality because saying "build a judge agent that evaluates the rendered diagram" is easy when you don't have to be the one writing the Bedrock API integration.


## It's not autopilot

I want to be clear about this. Claude didn't architect this tool. I did. Claude doesn't know what a forward-deployed engineer needs when they walk into a new AWS account. It doesn't know that guessed relationships are worse than no relationships. It doesn't know that a Well-Architected audit is more useful than a pretty diagram. It doesn't have opinions about any of this.

I have opinions about all of this. Claude is fast at turning opinions into code.

That's the whole thing. I'm coding again because the bottleneck moved. It used to be implementation. Now it's ideas. And I have plenty of those.
