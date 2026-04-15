"""Well-Architected Framework audit engine.

Loads check definitions from YAML files and evaluates them against
a scan inventory. Every finding is backed by concrete resource data —
no assumptions, no heuristics.
"""

import os
import re
from collections import defaultdict

import yaml


CHECKS_DIR = os.path.join(os.path.dirname(__file__), "checks")

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


class Finding:
    """A single audit finding for one resource."""

    __slots__ = ("check_id", "title", "severity", "pillar", "resource_type",
                 "resource_id", "resource_name", "region", "recommendation",
                 "frameworks")

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)

    def to_dict(self):
        return {s: getattr(self, s) for s in self.__slots__}


class Auditor:
    """Evaluates an inventory against Well-Architected check definitions."""

    def __init__(self, inventory):
        self.inventory = inventory
        self.services = inventory.get("services", {})
        self.relationships = inventory.get("relationships", [])
        self.checks = []
        self._load_checks()

    def _load_checks(self):
        """Load all YAML check files from the checks directory."""
        for filename in sorted(os.listdir(CHECKS_DIR)):
            if not filename.endswith(".yaml"):
                continue
            path = os.path.join(CHECKS_DIR, filename)
            with open(path) as f:
                checks = yaml.safe_load(f)
            if checks:
                self.checks.extend(checks)

    def audit(self, pillars=None, severities=None):
        """Run all checks and return a list of Finding objects.

        Args:
            pillars: Optional list of pillars to filter (e.g. ["security", "cost"])
            severities: Optional list of severities to filter (e.g. ["critical", "warning"])
        """
        findings = []

        for check in self.checks:
            if pillars and check["pillar"] not in pillars:
                continue
            if severities and check["severity"] not in severities:
                continue

            check_findings = self._evaluate_check(check)
            findings.extend(check_findings)

        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.check_id))
        return findings

    def _evaluate_check(self, check):
        """Evaluate a single check definition against the inventory."""
        condition = check["condition"]
        ctype = condition["type"]
        resource_type = check["resource_type"]
        resources = self.services.get(resource_type, [])

        # Apply filter if present
        filt = condition.get("filter")

        if ctype == "zero_resources":
            if len(resources) == 0:
                return [self._make_finding(check, resource_id="N/A", resource_name="N/A", region="global")]
            return []

        if ctype == "cross_ref":
            return self._evaluate_cross_ref(check, condition["check"])

        findings = []
        for r in resources:
            if filt and not self._passes_filter(r, filt):
                continue
            if self._resource_matches(r, condition, ctype):
                findings.append(self._make_finding(
                    check,
                    resource_id=r.get("id") or r.get("arn", "unknown"),
                    resource_name=r.get("name", ""),
                    region=r.get("region", ""),
                ))
        return findings

    def _resource_matches(self, resource, condition, ctype):
        """Check if a single resource matches a condition."""
        field = condition.get("field")
        value = condition.get("value")

        if ctype == "field_equals":
            return resource.get(field) == value

        if ctype == "field_not_equals":
            return resource.get(field) != value

        if ctype == "field_present":
            v = resource.get(field)
            return v is not None and v != "" and v != []

        if ctype == "field_absent":
            v = resource.get(field)
            return v is None or v == "" or v == []

        if ctype == "field_empty":
            v = resource.get(field)
            return v is None or v == "" or v == [] or v == 0

        if ctype == "field_empty_list":
            v = resource.get(field)
            return not v or (isinstance(v, list) and len(v) == 0)

        if ctype == "field_less_than":
            v = resource.get(field)
            return v is not None and v < value

        if ctype == "field_greater_than":
            v = resource.get(field)
            return v is not None and v > value

        if ctype == "field_in":
            return resource.get(field) in condition.get("values", [])

        if ctype == "field_not_in":
            return resource.get(field) not in condition.get("values", [])

        if ctype == "field_regex":
            v = resource.get(field, "")
            return bool(re.search(condition["pattern"], str(v)))

        if ctype == "field_not_regex":
            v = resource.get(field, "")
            return not bool(re.search(condition["pattern"], str(v)))

        if ctype == "list_contains":
            v = resource.get(field, [])
            if isinstance(v, list):
                return value in v
            return False

        if ctype == "list_not_contains":
            v = resource.get(field, [])
            if isinstance(v, list):
                return value not in v
            return True

        if ctype == "rule_match":
            return self._check_sg_rules(resource, condition)

        if ctype == "rule_match_exclude_ports":
            return self._check_sg_rules_exclude_ports(resource, condition)

        if ctype == "iam_full_admin":
            actions = resource.get("allowed_actions", [])
            allowed_res = resource.get("allowed_resources", [])
            return "*" in actions and "*" in allowed_res

        return False

    def _passes_filter(self, resource, filt):
        """Check if a resource passes a pre-filter."""
        field = filt["field"]
        op = filt["op"]
        value = filt["value"]
        actual = resource.get(field)

        if op == "equals":
            return actual == value
        if op == "not_equals":
            return actual != value
        return True

    def _check_sg_rules(self, sg, condition):
        """Check if any SG rule matches criteria (open CIDR + port)."""
        match = condition.get("match", {})
        cidr_check = match.get("cidr_contains")
        from_port = match.get("from_port")
        to_port = match.get("to_port")
        protocol = match.get("protocol")

        for rule in sg.get(condition["field"], []):
            if cidr_check and cidr_check not in rule.get("cidr_blocks", []):
                continue
            if protocol is not None and rule.get("protocol") != protocol:
                continue
            if from_port is not None and to_port is not None:
                rule_from = rule.get("from_port")
                rule_to = rule.get("to_port")
                if rule_from is None or rule_to is None:
                    # protocol -1 (all traffic) has no ports
                    if rule.get("protocol") == "-1":
                        return True
                    continue
                if rule_from <= from_port and rule_to >= to_port:
                    return True
            elif cidr_check:
                # No port filter, just CIDR match
                return True
        return False

    def _check_sg_rules_exclude_ports(self, sg, condition):
        """Check if any SG rule is open to the world on non-excluded ports."""
        match = condition.get("match", {})
        cidr_check = match.get("cidr_contains")
        exclude_ports = set(match.get("exclude_ports", []))

        for rule in sg.get(condition["field"], []):
            if cidr_check and cidr_check not in rule.get("cidr_blocks", []):
                continue
            if rule.get("protocol") == "-1":
                return True  # All traffic
            from_port = rule.get("from_port")
            to_port = rule.get("to_port")
            if from_port is not None and to_port is not None:
                if from_port == to_port and from_port in exclude_ports:
                    continue
                return True
        return False

    # --- Cross-reference checks ---

    def _evaluate_cross_ref(self, check, check_name):
        """Evaluate checks that need to cross-reference multiple resource types."""
        method = getattr(self, f"_xref_{check_name}", None)
        if not method:
            return []
        return method(check)

    def _xref_single_az_deployment(self, check):
        """Check if all EC2 instances are in a single AZ."""
        instances = [i for i in self.services.get("ec2_instances", [])
                     if i.get("state") == "running"]
        if len(instances) < 2:
            return []
        azs = set()
        for inst in instances:
            subnet_id = inst.get("subnet_id")
            if subnet_id:
                for s in self.services.get("subnets", []):
                    if s["id"] == subnet_id:
                        azs.add(s.get("az", ""))
                        break
        if len(azs) == 1:
            return [self._make_finding(
                check,
                resource_id=f"{len(instances)} instances",
                resource_name=f"All in {azs.pop()}",
                region=instances[0].get("region", ""),
            )]
        return []

    def _xref_single_nat_multi_az(self, check):
        """Check for single NAT gateway when multiple AZs have subnets."""
        nats = self.services.get("nat_gateways", [])
        subnets = self.services.get("subnets", [])
        if len(nats) != 1 or len(subnets) < 2:
            return []
        azs = set(s.get("az", "") for s in subnets)
        if len(azs) > 1:
            return [self._make_finding(
                check,
                resource_id=nats[0]["id"],
                resource_name=nats[0].get("name", ""),
                region=nats[0].get("region", ""),
            )]
        return []

    def _xref_vpc_single_az(self, check):
        """Check if any VPC has subnets in only one AZ."""
        subnets = self.services.get("subnets", [])
        vpc_azs = defaultdict(set)
        for s in subnets:
            vpc_azs[s.get("vpc_id", "")].add(s.get("az", ""))

        findings = []
        for vpc in self.services.get("vpcs", []):
            azs = vpc_azs.get(vpc["id"], set())
            if len(azs) == 1 and not vpc.get("is_default"):
                findings.append(self._make_finding(
                    check,
                    resource_id=vpc["id"],
                    resource_name=vpc.get("name", ""),
                    region=vpc.get("region", ""),
                ))
        return findings

    def _xref_nat_gateway_count_high(self, check):
        """Flag if more than 3 NAT gateways exist."""
        nats = self.services.get("nat_gateways", [])
        if len(nats) > 3:
            return [self._make_finding(
                check,
                resource_id=f"{len(nats)} NAT gateways",
                resource_name="",
                region="multiple",
            )]
        return []

    def _xref_sg_not_attached(self, check):
        """Find security groups not referenced by any resource."""
        used_sgs = set()
        for inst in self.services.get("ec2_instances", []):
            used_sgs.update(inst.get("security_groups", []))
        for lb in self.services.get("load_balancers", []):
            used_sgs.update(lb.get("security_groups", []))
        for rds in self.services.get("rds_instances", []):
            used_sgs.update(rds.get("security_groups", []))

        findings = []
        for sg in self.services.get("security_groups", []):
            if sg["id"] not in used_sgs and sg.get("name") != "default":
                findings.append(self._make_finding(
                    check,
                    resource_id=sg["id"],
                    resource_name=sg.get("name", ""),
                    region=sg.get("region", ""),
                ))
        return findings

    def _xref_region_count_high(self, check):
        """Flag if resources span more than 4 regions."""
        regions = set()
        for service_name, resources in self.services.items():
            for r in resources:
                reg = r.get("region", "")
                if reg and reg != "global":
                    regions.add(reg)
        if len(regions) > 4:
            return [self._make_finding(
                check,
                resource_id=f"{len(regions)} regions",
                resource_name=", ".join(sorted(regions)),
                region="multiple",
            )]
        return []

    # --- Helpers ---

    def _make_finding(self, check, resource_id, resource_name, region):
        return Finding(
            check_id=check["id"],
            title=check["title"],
            severity=check["severity"],
            pillar=check["pillar"],
            resource_type=check["resource_type"],
            resource_id=resource_id,
            resource_name=resource_name,
            region=region,
            recommendation=check.get("recommendation", ""),
            frameworks=check.get("frameworks", []),
        )

    def summary(self, findings):
        """Return a summary dict of findings by severity and pillar."""
        by_severity = defaultdict(int)
        by_pillar = defaultdict(lambda: defaultdict(int))
        for f in findings:
            by_severity[f.severity] += 1
            by_pillar[f.pillar][f.severity] += 1
        return {
            "total": len(findings),
            "by_severity": dict(by_severity),
            "by_pillar": {p: dict(s) for p, s in by_pillar.items()},
        }

    def generate_report(self, findings, output_path):
        """Generate a markdown action items report."""
        summary = self.summary(findings)

        lines = [
            "# Well-Architected Audit Report",
            "",
            f"**Account:** {self.inventory.get('account_id', 'Unknown')}",
            f"**Scanned:** {self.inventory.get('scan_timestamp', 'Unknown')}",
            f"**Total findings:** {summary['total']}",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in ["critical", "warning", "info"]:
            count = summary["by_severity"].get(sev, 0)
            if count:
                lines.append(f"| {sev.upper()} | {count} |")
        lines.append("")

        lines.extend([
            "| Pillar | Critical | Warning | Info |",
            "|--------|----------|---------|------|",
        ])
        pillar_order = ["security", "reliability", "performance", "cost",
                        "operational_excellence", "sustainability"]
        for pillar in pillar_order:
            counts = summary["by_pillar"].get(pillar, {})
            if counts:
                lines.append(
                    f"| {pillar.replace('_', ' ').title()} "
                    f"| {counts.get('critical', 0)} "
                    f"| {counts.get('warning', 0)} "
                    f"| {counts.get('info', 0)} |"
                )
        lines.append("")
        lines.append("---")
        lines.append("")

        # Group findings by severity then pillar
        lines.append("## Action Items")
        lines.append("")

        for sev in ["critical", "warning", "info"]:
            sev_findings = [f for f in findings if f.severity == sev]
            if not sev_findings:
                continue

            sev_label = {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"}[sev]
            lines.append(f"### {sev_label}")
            lines.append("")

            # Group by check_id
            by_check = defaultdict(list)
            for f in sev_findings:
                by_check[f.check_id].append(f)

            for check_id, check_findings in by_check.items():
                first = check_findings[0]
                fw = ""
                if first.frameworks:
                    fw = f" `[{', '.join(first.frameworks)}]`"

                lines.append(f"#### {first.title}{fw}")
                lines.append("")
                lines.append(f"**{first.recommendation}**")
                lines.append("")

                lines.append("| Resource | Name | Region |")
                lines.append("|----------|------|--------|")
                for f in check_findings[:50]:  # Cap at 50 per check
                    lines.append(f"| {f.resource_id} | {f.resource_name} | {f.region} |")
                if len(check_findings) > 50:
                    lines.append(f"| ... and {len(check_findings) - 50} more | | |")
                lines.append("")

        lines.append("---")
        lines.append("")
        lines.append("*Generated by [AWS Cartographer](https://github.com/blowenstein0/aws-cartographer)*")
        lines.append("")

        with open(output_path, "w") as f:
            f.write("\n".join(lines))
