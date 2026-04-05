"""CLI entry point for AWS Cartographer."""

import json
import os
import sys
import zipfile

import click
from rich.console import Console
from rich.panel import Panel

from cartographer.scanner import Scanner
from cartographer.diagram import DiagramGenerator
from cartographer.report import ReportGenerator
from cartographer.wellarchitected import Auditor

console = Console()


@click.group()
@click.version_option(package_name="aws-cartographer")
def main():
    """AWS Cartographer - Scan AWS accounts and generate architecture diagrams."""
    pass


@main.command()
@click.option("--role-arn", default=None, help="IAM role ARN to assume for scanning")
@click.option("--use-current-credentials", is_flag=True, help="Use current AWS credentials instead of assuming a role")
@click.option("--region", default=None, help="AWS region to scan (default: all enabled regions)")
@click.option("--output", "output_dir", default="./output", help="Output directory for results")
@click.option("--json-only", is_flag=True, help="Only output JSON inventory, skip diagram generation")
@click.option("--agentic", is_flag=True, help="Use AI-powered diagram generation (requires Bedrock access)")
@click.option("--bedrock-region", default="us-east-1", help="AWS region for Bedrock API calls")
@click.option("--bedrock-model", default="us.anthropic.claude-haiku-4-5-20251001-v1:0", help="Bedrock model ID")
@click.option("--audit/--no-audit", "run_audit", default=True, help="Run Well-Architected audit after scan")
@click.option("--session-name", default="cartographer", help="STS session name")
@click.option("--external-id", default=None, help="External ID for role assumption")
def scan(role_arn, use_current_credentials, region, output_dir, json_only, agentic, bedrock_region, bedrock_model, run_audit, session_name, external_id):
    """Scan an AWS account and generate architecture diagram."""
    if not role_arn and not use_current_credentials:
        raise click.UsageError("Either --role-arn or --use-current-credentials is required.")

    os.makedirs(output_dir, exist_ok=True)

    identity_label = "current credentials" if use_current_credentials else role_arn
    console.print(Panel.fit(
        f"[bold blue]AWS Cartographer[/bold blue]\n"
        f"Identity: {identity_label}\n"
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
        use_current_credentials=use_current_credentials,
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
    diagram_path = os.path.join(output_dir, "architecture")
    if agentic:
        from cartographer.d2_diagram import AgenticDiagramGenerator
        console.print("[bold blue]Using AI-powered diagram generation...[/bold blue]")
        diagram_gen = AgenticDiagramGenerator(
            inventory, region=bedrock_region, model_id=bedrock_model,
        )
        diagram_gen.generate(diagram_path)
    else:
        with console.status("[bold green]Generating architecture diagram..."):
            diagram_gen = DiagramGenerator(inventory)
            diagram_gen.generate(diagram_path)
    console.print(f"[green]Diagram written to {diagram_path}.png[/green]")

    # Step 4: Generate report
    with console.status("[bold green]Generating documentation..."):
        report_path = os.path.join(output_dir, "report.md")
        report_gen = ReportGenerator(inventory)
        report_gen.generate(report_path)
    console.print(f"[green]Report written to {report_path}[/green]")

    # Step 5: Run Well-Architected audit
    audit_path = None
    if run_audit:
        with console.status("[bold green]Running Well-Architected audit..."):
            auditor = Auditor(inventory)
            findings = auditor.audit()
            audit_path = os.path.join(output_dir, "action_items.md")
            auditor.generate_report(findings, audit_path)

        audit_summary = auditor.summary(findings)
        critical_count = audit_summary["by_severity"].get("critical", 0)
        warning_count = audit_summary["by_severity"].get("warning", 0)
        if critical_count:
            console.print(f"[red]Audit: {critical_count} critical, {warning_count} warning findings[/red]")
        elif warning_count:
            console.print(f"[yellow]Audit: {warning_count} warning findings[/yellow]")
        else:
            console.print("[green]Audit: No critical or warning findings[/green]")

    # Step 6: Zip output files and clean up intermediate files
    zip_path = os.path.join(output_dir, "cartographer-output.zip")
    output_files = [inventory_path, f"{diagram_path}.png", report_path]
    svg_file = f"{diagram_path}.svg"
    if os.path.exists(svg_file):
        output_files.append(svg_file)
    if audit_path:
        output_files.append(audit_path)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fpath in output_files:
            zf.write(fpath, os.path.basename(fpath))

    # Remove intermediate .d2 file
    d2_file = f"{diagram_path}.d2"
    if os.path.exists(d2_file):
        os.remove(d2_file)

    console.print(f"[green]Zipped output to {zip_path}[/green]")

    results_text = (
        f"[bold green]Scan complete![/bold green]\n\n"
        f"  Inventory: {inventory_path}\n"
        f"  Diagram:   {diagram_path}.png\n"
        f"  Report:    {report_path}"
    )
    if audit_path:
        results_text += f"\n  Audit:     {audit_path}"
    results_text += f"\n  Bundle:    {zip_path}"

    console.print(Panel.fit(results_text, title="Results"))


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


@main.command()
@click.option("--inventory", required=True, type=click.Path(exists=True), help="Path to inventory.json from a scan")
@click.option("--output", "output_path", default=None, help="Output path for action items report (default: action_items.md next to inventory)")
@click.option("--pillar", multiple=True, default=None, help="Filter by pillar (security, reliability, performance, cost, operational_excellence, sustainability)")
@click.option("--severity", multiple=True, default=None, help="Filter by severity (critical, warning, info)")
@click.option("--json-output", "json_out", is_flag=True, help="Output findings as JSON instead of markdown")
def audit(inventory, output_path, pillar, severity, json_out):
    """Audit an inventory against Well-Architected best practices."""
    with open(inventory) as f:
        inventory_data = json.load(f)

    pillar_filter = list(pillar) if pillar else None
    severity_filter = list(severity) if severity else None

    with console.status("[bold green]Running Well-Architected audit..."):
        auditor = Auditor(inventory_data)
        findings = auditor.audit(pillars=pillar_filter, severities=severity_filter)

    summary = auditor.summary(findings)

    # Display summary
    sev_parts = []
    for sev in ["critical", "warning", "info"]:
        count = summary["by_severity"].get(sev, 0)
        if count:
            color = {"critical": "red", "warning": "yellow", "info": "blue"}[sev]
            sev_parts.append(f"[{color}]{count} {sev}[/{color}]")

    console.print(Panel.fit(
        f"[bold]Well-Architected Audit Results[/bold]\n\n"
        f"  Total findings: {summary['total']}\n"
        f"  {', '.join(sev_parts)}",
        title="Audit Summary",
    ))

    # Print critical findings inline
    critical = [f for f in findings if f.severity == "critical"]
    if critical:
        console.print("\n[bold red]Critical Findings:[/bold red]")
        seen = set()
        for f in critical:
            if f.check_id not in seen:
                count = len([x for x in critical if x.check_id == f.check_id])
                console.print(f"  [red]✗[/red] {f.title} ({count} resource{'s' if count > 1 else ''})")
                seen.add(f.check_id)

    # Write report
    if json_out:
        if not output_path:
            output_path = os.path.join(os.path.dirname(inventory), "audit_findings.json")
        with open(output_path, "w") as f:
            json.dump([fd.to_dict() for fd in findings], f, indent=2, default=str)
    else:
        if not output_path:
            output_path = os.path.join(os.path.dirname(inventory), "action_items.md")
        auditor.generate_report(findings, output_path)

    console.print(f"\n[green]Report written to {output_path}[/green]")


if __name__ == "__main__":
    main()
