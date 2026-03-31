"""CLI entry point for AWS Cartographer."""

import json
import os
import sys

import click
from rich.console import Console
from rich.panel import Panel

from cartographer.scanner import Scanner
from cartographer.diagram import DiagramGenerator
from cartographer.report import ReportGenerator

console = Console()


@click.group()
@click.version_option(package_name="aws-cartographer")
def main():
    """AWS Cartographer - Scan AWS accounts and generate architecture diagrams."""
    pass


@main.command()
@click.option("--role-arn", required=True, help="IAM role ARN to assume for scanning")
@click.option("--region", default=None, help="AWS region to scan (default: all enabled regions)")
@click.option("--output", "output_dir", default="./output", help="Output directory for results")
@click.option("--json-only", is_flag=True, help="Only output JSON inventory, skip diagram generation")
@click.option("--session-name", default="cartographer", help="STS session name")
@click.option("--external-id", default=None, help="External ID for role assumption")
def scan(role_arn, region, output_dir, json_only, session_name, external_id):
    """Scan an AWS account and generate architecture diagram."""
    os.makedirs(output_dir, exist_ok=True)

    console.print(Panel.fit(
        f"[bold blue]AWS Cartographer[/bold blue]\n"
        f"Role: {role_arn}\n"
        f"Region: {region or 'all enabled regions'}\n"
        f"Output: {output_dir}",
        title="Scan Configuration",
    ))

    # Step 1: Assume role and scan
    scanner = Scanner(
        role_arn=role_arn,
        region=region,
        session_name=session_name,
        external_id=external_id,
    )

    with console.status("[bold green]Assuming IAM role..."):
        scanner.assume_role()
    console.print("[green]Role assumed successfully.[/green]")

    with console.status("[bold green]Discovering regions..."):
        regions = scanner.discover_regions()
    console.print(f"[green]Scanning {len(regions)} region(s): {', '.join(regions)}[/green]")

    with console.status("[bold green]Scanning AWS services..."):
        inventory = scanner.scan_all(regions)

    resource_count = sum(len(resources) for resources in inventory["services"].values())
    console.print(f"[green]Found {resource_count} resources across {len(inventory['services'])} service categories.[/green]")

    # Step 2: Write inventory JSON
    inventory_path = os.path.join(output_dir, "inventory.json")
    with open(inventory_path, "w") as f:
        json.dump(inventory, f, indent=2, default=str)
    console.print(f"[green]Inventory written to {inventory_path}[/green]")

    if json_only:
        console.print("[bold green]Done (JSON only mode).[/bold green]")
        return

    # Step 3: Generate diagram
    with console.status("[bold green]Generating architecture diagram..."):
        diagram_path = os.path.join(output_dir, "architecture")
        diagram_gen = DiagramGenerator(inventory)
        diagram_gen.generate(diagram_path)
    console.print(f"[green]Diagram written to {diagram_path}.png[/green]")

    # Step 4: Generate report
    with console.status("[bold green]Generating documentation..."):
        report_path = os.path.join(output_dir, "report.md")
        report_gen = ReportGenerator(inventory)
        report_gen.generate(report_path)
    console.print(f"[green]Report written to {report_path}[/green]")

    console.print(Panel.fit(
        f"[bold green]Scan complete![/bold green]\n\n"
        f"  Inventory: {inventory_path}\n"
        f"  Diagram:   {diagram_path}.png\n"
        f"  Report:    {report_path}",
        title="Results",
    ))


@main.command()
@click.option("--baseline", required=True, type=click.Path(exists=True), help="Path to baseline inventory.json")
@click.option("--current", required=True, type=click.Path(exists=True), help="Path to current inventory.json")
@click.option("--output", "output_path", default=None, help="Output path for diff report")
def diff(baseline, current, output_path):
    """Compare two scan inventories to detect drift."""
    with open(baseline) as f:
        baseline_data = json.load(f)
    with open(current) as f:
        current_data = json.load(f)

    added = {}
    removed = {}
    unchanged_count = 0

    all_services = set(list(baseline_data.get("services", {}).keys()) + list(current_data.get("services", {}).keys()))

    for service in sorted(all_services):
        baseline_resources = {r.get("id", r.get("arn", str(r))): r for r in baseline_data.get("services", {}).get(service, [])}
        current_resources = {r.get("id", r.get("arn", str(r))): r for r in current_data.get("services", {}).get(service, [])}

        new_ids = set(current_resources.keys()) - set(baseline_resources.keys())
        removed_ids = set(baseline_resources.keys()) - set(current_resources.keys())

        if new_ids:
            added[service] = [current_resources[rid] for rid in new_ids]
        if removed_ids:
            removed[service] = [baseline_resources[rid] for rid in removed_ids]
        unchanged_count += len(set(current_resources.keys()) & set(baseline_resources.keys()))

    console.print(Panel.fit(
        f"[bold blue]Drift Report[/bold blue]\n\n"
        f"  Added:     {sum(len(v) for v in added.values())} resources\n"
        f"  Removed:   {sum(len(v) for v in removed.values())} resources\n"
        f"  Unchanged: {unchanged_count} resources",
        title="Drift Summary",
    ))

    if added:
        console.print("\n[bold green]Added Resources:[/bold green]")
        for service, resources in added.items():
            for r in resources:
                console.print(f"  + [{service}] {r.get('id', r.get('arn', 'unknown'))}")

    if removed:
        console.print("\n[bold red]Removed Resources:[/bold red]")
        for service, resources in removed.items():
            for r in resources:
                console.print(f"  - [{service}] {r.get('id', r.get('arn', 'unknown'))}")

    if output_path:
        diff_data = {
            "baseline_account": baseline_data.get("account_id"),
            "baseline_timestamp": baseline_data.get("scan_timestamp"),
            "current_timestamp": current_data.get("scan_timestamp"),
            "added": added,
            "removed": removed,
            "unchanged_count": unchanged_count,
        }
        with open(output_path, "w") as f:
            json.dump(diff_data, f, indent=2, default=str)
        console.print(f"\n[green]Diff report written to {output_path}[/green]")


if __name__ == "__main__":
    main()
