#!/usr/bin/env python3
"""CDK app for AWS Cartographer scheduled scanning infrastructure."""

import aws_cdk as cdk

from stacks.cartographer_stack import CartographerStack

app = cdk.App()

CartographerStack(
    app,
    "CartographerStack",
    env=cdk.Environment(
        account=app.node.try_get_context("account"),
        region=app.node.try_get_context("region") or "us-east-1",
    ),
    description="AWS Cartographer - Scheduled account scanning and architecture documentation",
)

app.synth()
