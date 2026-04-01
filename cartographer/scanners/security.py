"""Scan security services: IAM, KMS, Secrets Manager, WAF, ACM."""

from cartographer.scanners import BaseScanner


class SecurityScanner(BaseScanner):
    def scan(self):
        results = {}

        # IAM is global - only scan in us-east-1
        if self.region == "us-east-1":
            roles = self._scan_iam_roles()
            if roles:
                results["iam_roles"] = roles

        keys = self._scan_kms()
        if keys:
            results["kms_keys"] = keys

        secrets = self._scan_secrets_manager()
        if secrets:
            results["secrets"] = secrets

        certs = self._scan_acm()
        if certs:
            results["acm_certificates"] = certs

        # WAF is global - scan in us-east-1
        if self.region == "us-east-1":
            web_acls = self._scan_waf()
            if web_acls:
                results["waf_web_acls"] = web_acls

        security_groups = self._scan_security_groups()
        if security_groups:
            results["security_groups"] = security_groups

        return results

    def _scan_iam_roles(self):
        iam = self.session.client("iam", region_name=self.region)
        roles = []
        paginator = iam.get_paginator("list_roles")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for role in page.get("Roles", []):
                # Skip AWS service-linked roles for cleaner output
                if role.get("Path", "").startswith("/aws-service-role/"):
                    continue

                role_name = role["RoleName"]

                attached = self._safe_call(
                    lambda: iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"],
                    default=[],
                )

                # Collect all policy statements for this role
                policy_statements = []

                # Inline policies
                inline_names = self._safe_call(
                    lambda: iam.list_role_policies(RoleName=role_name)["PolicyNames"],
                    default=[],
                )
                for policy_name in inline_names:
                    doc = self._safe_call(
                        lambda: iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)["PolicyDocument"],
                        default={},
                    )
                    policy_statements.extend(doc.get("Statement", []))

                # Managed policies - fetch the actual policy document
                for policy in attached:
                    policy_arn = policy["PolicyArn"]
                    policy_meta = self._safe_call(
                        lambda: iam.get_policy(PolicyArn=policy_arn)["Policy"],
                        default={},
                    )
                    if policy_meta:
                        version_id = policy_meta.get("DefaultVersionId", "v1")
                        version = self._safe_call(
                            lambda: iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)["PolicyVersion"],
                            default={},
                        )
                        doc = version.get("Document", {})
                        policy_statements.extend(doc.get("Statement", []))

                # Extract allowed actions and resource ARNs
                allowed_actions = []
                allowed_resources = []
                for stmt in policy_statements:
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    allowed_actions.extend(actions)

                    resources = stmt.get("Resource", [])
                    if isinstance(resources, str):
                        resources = [resources]
                    allowed_resources.extend(resources)

                roles.append({
                    "arn": role["Arn"],
                    "id": role_name,
                    "type": "iam_role",
                    "region": "global",
                    "name": role_name,
                    "path": role.get("Path"),
                    "max_session_duration": role.get("MaxSessionDuration"),
                    "attached_policies": [p["PolicyName"] for p in attached],
                    "trust_policy_principals": self._extract_principals(role.get("AssumeRolePolicyDocument", {})),
                    "allowed_actions": allowed_actions,
                    "allowed_resources": allowed_resources,
                })
        return roles

    def _extract_principals(self, policy_doc):
        """Extract principals from a trust policy document."""
        principals = []
        for statement in policy_doc.get("Statement", []):
            principal = statement.get("Principal", {})
            if isinstance(principal, str):
                principals.append(principal)
            elif isinstance(principal, dict):
                for ptype, pvals in principal.items():
                    if isinstance(pvals, str):
                        principals.append(pvals)
                    elif isinstance(pvals, list):
                        principals.extend(pvals)
        return principals

    def _scan_kms(self):
        kms = self.session.client("kms", region_name=self.region)
        keys = []
        paginator = kms.get_paginator("list_keys")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for key in page.get("Keys", []):
                info = self._safe_call(
                    lambda: kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"],
                    default={},
                )
                if not info or info.get("KeyManager") == "AWS":
                    continue  # Skip AWS-managed keys
                aliases = self._safe_call(
                    lambda: kms.list_aliases(KeyId=key["KeyId"])["Aliases"],
                    default=[],
                )
                alias_names = [a["AliasName"] for a in aliases]
                keys.append({
                    "arn": info.get("Arn"),
                    "id": key["KeyId"],
                    "type": "kms_key",
                    "region": self.region,
                    "name": alias_names[0] if alias_names else key["KeyId"],
                    "description": info.get("Description"),
                    "state": info.get("KeyState"),
                    "key_usage": info.get("KeyUsage"),
                    "aliases": alias_names,
                })
        return keys

    def _scan_secrets_manager(self):
        sm = self.session.client("secretsmanager", region_name=self.region)
        secrets = []
        paginator = sm.get_paginator("list_secrets")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for s in page.get("SecretList", []):
                secrets.append({
                    "arn": s["ARN"],
                    "id": s["Name"],
                    "type": "secret",
                    "region": self.region,
                    "name": s["Name"],
                    "description": s.get("Description"),
                    "last_rotated": s.get("LastRotatedDate"),
                    "rotation_enabled": s.get("RotationEnabled", False),
                })
        return secrets

    def _scan_acm(self):
        acm = self.session.client("acm", region_name=self.region)
        certs = []
        paginator = acm.get_paginator("list_certificates")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for cert in page.get("CertificateSummaryList", []):
                certs.append({
                    "arn": cert["CertificateArn"],
                    "id": cert["CertificateArn"].split("/")[-1],
                    "type": "acm_certificate",
                    "region": self.region,
                    "name": cert.get("DomainName"),
                    "domain": cert.get("DomainName"),
                    "status": cert.get("Status"),
                    "in_use": bool(cert.get("InUse")),
                })
        return certs

    def _scan_waf(self):
        waf = self.session.client("wafv2", region_name=self.region)
        web_acls = []
        for scope in ["REGIONAL", "CLOUDFRONT"]:
            raw = self._safe_call(
                lambda: waf.list_web_acls(Scope=scope)["WebACLs"],
                default=[],
            )
            for acl in raw:
                web_acls.append({
                    "arn": acl["ARN"],
                    "id": acl["Id"],
                    "type": "waf_web_acl",
                    "region": "global" if scope == "CLOUDFRONT" else self.region,
                    "name": acl["Name"],
                    "scope": scope,
                })
        return web_acls

    def _scan_security_groups(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        sgs = []
        raw = self._safe_call(lambda: ec2.describe_security_groups()["SecurityGroups"], default=[])
        for sg in raw:
            inbound_rules = []
            for perm in sg.get("IpPermissions", []):
                rule = {
                    "protocol": perm.get("IpProtocol"),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "source_sg_ids": [p["GroupId"] for p in perm.get("UserIdGroupPairs", [])],
                    "cidr_blocks": [r["CidrIp"] for r in perm.get("IpRanges", [])],
                }
                inbound_rules.append(rule)

            outbound_rules = []
            for perm in sg.get("IpPermissionsEgress", []):
                rule = {
                    "protocol": perm.get("IpProtocol"),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "dest_sg_ids": [p["GroupId"] for p in perm.get("UserIdGroupPairs", [])],
                    "cidr_blocks": [r["CidrIp"] for r in perm.get("IpRanges", [])],
                }
                outbound_rules.append(rule)

            sgs.append({
                "id": sg["GroupId"],
                "type": "security_group",
                "region": self.region,
                "name": sg.get("GroupName"),
                "description": sg.get("Description"),
                "vpc_id": sg.get("VpcId"),
                "inbound_rules": inbound_rules,
                "outbound_rules": outbound_rules,
            })
        return sgs
