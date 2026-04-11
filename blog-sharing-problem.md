# I built something with AI and I don't know how to show you

I built a tool last week. AWS Cartographer. Scans an AWS account, generates architecture diagrams with AI agents, runs a Well-Architected audit. Five days, ~4,000 lines of code, 108 tests. I'm proud of it.

Now I want to share it and I have no idea what to actually share.


## The old way was simple

You wrote code. You pushed it to GitHub. People read the code. Maybe you wrote a blog post walking through the interesting parts. The code was the artifact. The blog was color commentary.

That worked because the code told the story. You could look at a commit history and understand what happened. You could read a function and see the decisions. The craft was visible in the output.


## What's the artifact now?

I built this with Claude Code. The code is on GitHub. You can read it. It's clean, it works, it has tests. But if you read it, you're reading Claude's code. My fingerprints are on the architecture, the decisions about what to build and why. Claude's fingerprints are on the implementation, the syntax, the patterns, the test structure.

So do I share the code? Sure, but it doesn't tell you what I actually did.

Do I share the conversation? I had hours of back-and-forth with Claude. "Build this. No, not like that. The relationships should come from IAM policies, not guesses. The diagram layout is terrible, research alternatives. Try a planner/generator/judge loop." That conversation is where the real work happened. But it's thousands of messages and most of them are boring.

Do I write a markdown that says "here's how to build this from scratch"? That's a tutorial for a thing I didn't build from scratch. It's a recipe pretending I measured the ingredients when really I said "make it taste like this."


## What I actually contributed

I keep coming back to this. My contribution was:

Knowing that forward-deployed engineers need a fast way to understand new AWS accounts. Knowing that guessed relationships produce misleading diagrams. Deciding that the Well-Architected checks should be YAML-driven so non-engineers can contribute. Choosing the planner/generator/judge architecture for diagram generation. Recognizing that Graphviz couldn't do what I needed and pivoting to D2. Deciding the pattern detection should be deterministic, not LLM-based, to ground the planner in real data.

None of that is visible in the code. The code is the output. The thinking is the input. And the thinking happened in a conversation that reads like a Slack thread between me and a fast junior developer.


## The resume problem

If I were interviewing and someone asked me about this project, what do I show? The repo looks impressive. But a cynical interviewer would say "you just told Claude what to build." And they'd be right. And also wrong. Because knowing what to build is the hard part. But we don't have a format for showing that.

We have repos. We have blog posts. We have READMEs. We don't have a good format for "here are the 30 decisions I made and why, and here's the AI conversation where I made them."


## I think the answer is something like this post

The artifact might be the narrative. Not the code, not the conversation, not a tutorial. A post that says: here was the problem, here's how I thought about it, here are the decisions I made, here's what I tried that didn't work and why I pivoted.

That's what this blog is. And the one I wrote about the technical build. And maybe that's enough. You read those, you understand what I actually did. You look at the repo and you see that it works. You don't need to see the conversation because the conversation was just me having these same thoughts and telling Claude to execute them.

But I'll be honest, it still feels incomplete. Like I'm holding up a building and saying "I designed this" and the response is "yeah but you didn't lay any bricks." I know the design is the valuable part. It still feels weird to not have calloused hands.


## What I'd actually like to exist

A format that captures the decision trail. Not the full conversation, that's too noisy. Not just the code, that's too clean. Something that shows the key moments: the initial architecture decision, the pivot from Graphviz to D2, the choice to make the judge multimodal, the realization that model selection matters more than prompt engineering.

Like git blame but for ideas instead of lines.

I don't know what this looks like yet. But I think anyone building with AI is going to run into this. The work is real. The proof is hard to package.
