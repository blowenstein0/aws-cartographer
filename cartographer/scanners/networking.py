"""Scan networking services: VPC, ELB, CloudFront, Route 53, API Gateway, NAT Gateway, Transit GW, VPN, VPC Endpoints, Global Accelerator, Direct Connect."""

from cartographer.scanners import BaseScanner


class NetworkingScanner(BaseScanner):
    def scan(self):
        results = {}

        vpcs = self._scan_vpcs()
        if vpcs:
            results["vpcs"] = vpcs

        subnets = self._scan_subnets()
        if subnets:
            results["subnets"] = subnets

        load_balancers = self._scan_elb()
        if load_balancers:
            results["load_balancers"] = load_balancers

        target_groups = self._scan_target_groups()
        if target_groups:
            results["target_groups"] = target_groups

        nat_gateways = self._scan_nat_gateways()
        if nat_gateways:
            results["nat_gateways"] = nat_gateways

        api_gateways = self._scan_api_gateway()
        if api_gateways:
            results["api_gateways"] = api_gateways

        api_gw_v2 = self._scan_api_gateway_v2()
        if api_gw_v2:
            results["api_gateways_v2"] = api_gw_v2

        transit_gws = self._scan_transit_gateways()
        if transit_gws:
            results["transit_gateways"] = transit_gws

        vpn_connections = self._scan_vpn_connections()
        if vpn_connections:
            results["vpn_connections"] = vpn_connections

        vpc_endpoints = self._scan_vpc_endpoints()
        if vpc_endpoints:
            results["vpc_endpoints"] = vpc_endpoints

        direct_connects = self._scan_direct_connect()
        if direct_connects:
            results["direct_connect_connections"] = direct_connects

        network_firewalls = self._scan_network_firewall()
        if network_firewalls:
            results["network_firewalls"] = network_firewalls

        # Global services - scan only in us-east-1
        if self.region == "us-east-1":
            global_accelerators = self._scan_global_accelerator()
            if global_accelerators:
                results["global_accelerators"] = global_accelerators

            distributions = self._scan_cloudfront()
            if distributions:
                results["cloudfront_distributions"] = distributions

            hosted_zones, records = self._scan_route53()
            if hosted_zones:
                results["route53_hosted_zones"] = hosted_zones
            if records:
                results["route53_records"] = records

        return results

    def _scan_vpcs(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        vpcs = []
        raw = self._safe_call(lambda: ec2.describe_vpcs()["Vpcs"], default=[])

        # Batch-fetch flow logs for all VPCs in this region
        flow_logs_by_vpc = {}
        all_flow_logs = self._safe_call(
            lambda: ec2.describe_flow_logs(
                Filters=[{"Name": "resource-type", "Values": ["VPC"]}]
            )["FlowLogs"],
            default=[],
        )
        for fl in all_flow_logs:
            flow_logs_by_vpc.setdefault(fl["ResourceId"], []).append(fl)

        for vpc in raw:
            name = ""
            for tag in vpc.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            vpc_id = vpc["VpcId"]
            vpcs.append({
                "id": vpc_id,
                "type": "vpc",
                "region": self.region,
                "name": name or vpc_id,
                "cidr": vpc.get("CidrBlock"),
                "is_default": vpc.get("IsDefault", False),
                "state": vpc.get("State"),
                "flow_logs_enabled": len(flow_logs_by_vpc.get(vpc_id, [])) > 0,
                "tags": {t["Key"]: t["Value"] for t in vpc.get("Tags", [])},
            })
        return vpcs

    def _scan_subnets(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        subnets = []
        raw = self._safe_call(lambda: ec2.describe_subnets()["Subnets"], default=[])
        for s in raw:
            name = ""
            for tag in s.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            subnets.append({
                "id": s["SubnetId"],
                "type": "subnet",
                "region": self.region,
                "name": name or s["SubnetId"],
                "vpc_id": s["VpcId"],
                "cidr": s.get("CidrBlock"),
                "az": s.get("AvailabilityZone"),
                "public": s.get("MapPublicIpOnLaunch", False),
            })
        return subnets

    def _scan_elb(self):
        elbv2 = self.session.client("elbv2", region_name=self.region)
        lbs = []
        paginator = elbv2.get_paginator("describe_load_balancers")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for lb in page.get("LoadBalancers", []):
                # Get target groups for this LB
                tg_arns = []
                tgs = self._safe_call(
                    lambda: elbv2.describe_target_groups(LoadBalancerArn=lb["LoadBalancerArn"])["TargetGroups"],
                    default=[],
                )
                tg_arns = [tg["TargetGroupArn"] for tg in tgs]

                lbs.append({
                    "arn": lb["LoadBalancerArn"],
                    "id": lb["LoadBalancerName"],
                    "type": "load_balancer",
                    "region": self.region,
                    "name": lb["LoadBalancerName"],
                    "lb_type": lb.get("Type"),
                    "scheme": lb.get("Scheme"),
                    "dns_name": lb.get("DNSName"),
                    "vpc_id": lb.get("VpcId"),
                    "state": lb.get("State", {}).get("Code"),
                    "azs": [az["ZoneName"] for az in lb.get("AvailabilityZones", [])],
                    "security_groups": lb.get("SecurityGroups", []),
                    "target_group_arns": tg_arns,
                })
        return lbs

    def _scan_target_groups(self):
        elbv2 = self.session.client("elbv2", region_name=self.region)
        target_groups = []
        paginator = elbv2.get_paginator("describe_target_groups")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for tg in page.get("TargetGroups", []):
                target_groups.append({
                    "arn": tg["TargetGroupArn"],
                    "id": tg["TargetGroupName"],
                    "type": "target_group",
                    "region": self.region,
                    "name": tg["TargetGroupName"],
                    "protocol": tg.get("Protocol"),
                    "port": tg.get("Port"),
                    "target_type": tg.get("TargetType"),
                    "vpc_id": tg.get("VpcId"),
                    "health_check_path": tg.get("HealthCheckPath"),
                })
        return target_groups

    def _scan_nat_gateways(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        nats = []
        raw = self._safe_call(lambda: ec2.describe_nat_gateways()["NatGateways"], default=[])
        for ng in raw:
            name = ""
            for tag in ng.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            nats.append({
                "id": ng["NatGatewayId"],
                "type": "nat_gateway",
                "region": self.region,
                "name": name or ng["NatGatewayId"],
                "vpc_id": ng.get("VpcId"),
                "subnet_id": ng.get("SubnetId"),
                "state": ng.get("State"),
                "connectivity_type": ng.get("ConnectivityType"),
            })
        return nats

    def _scan_api_gateway(self):
        apigw = self.session.client("apigateway", region_name=self.region)
        apis = []
        raw = self._safe_call(lambda: apigw.get_rest_apis()["items"], default=[])
        for api in raw:
            # Get integrations to find Lambda targets
            integration_uris = []
            resources = self._safe_call(
                lambda: apigw.get_resources(restApiId=api["id"])["items"],
                default=[],
            )
            for resource in resources:
                for method in resource.get("resourceMethods", {}).keys():
                    integration = self._safe_call(
                        lambda: apigw.get_integration(
                            restApiId=api["id"],
                            resourceId=resource["id"],
                            httpMethod=method,
                        ),
                        default={},
                    )
                    uri = integration.get("uri", "")
                    if "lambda" in uri or "arn:aws:" in uri:
                        integration_uris.append(uri)

            apis.append({
                "id": api["id"],
                "type": "api_gateway",
                "region": self.region,
                "name": api.get("name"),
                "description": api.get("description"),
                "endpoint_type": api.get("endpointConfiguration", {}).get("types", []),
                "integration_uris": integration_uris,
            })
        return apis

    def _scan_api_gateway_v2(self):
        apigw2 = self.session.client("apigatewayv2", region_name=self.region)
        apis = []
        raw = self._safe_call(lambda: apigw2.get_apis()["Items"], default=[])
        for api in raw:
            apis.append({
                "id": api["ApiId"],
                "type": "api_gateway_v2",
                "region": self.region,
                "name": api.get("Name"),
                "protocol": api.get("ProtocolType"),
                "endpoint": api.get("ApiEndpoint"),
            })
        return apis

    def _scan_cloudfront(self):
        cf = self.session.client("cloudfront", region_name=self.region)
        distributions = []
        paginator = cf.get_paginator("list_distributions")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            dist_list = page.get("DistributionList", {})
            for dist in dist_list.get("Items", []):
                origins = []
                for origin in dist.get("Origins", {}).get("Items", []):
                    origins.append(origin.get("DomainName", ""))

                viewer_cert = dist.get("ViewerCertificate", {})
                min_tls = viewer_cert.get("MinimumProtocolVersion", "")
                web_acl_id = dist.get("WebACLId", "")
                logging = dist.get("Logging", {})

                distributions.append({
                    "id": dist["Id"],
                    "arn": dist["ARN"],
                    "type": "cloudfront_distribution",
                    "region": "global",
                    "name": dist.get("Comment") or dist["Id"],
                    "domain_name": dist.get("DomainName"),
                    "status": dist.get("Status"),
                    "enabled": dist.get("Enabled"),
                    "origins": origins,
                    "aliases": dist.get("Aliases", {}).get("Items", []),
                    "minimum_tls_version": min_tls,
                    "waf_web_acl_id": web_acl_id,
                    "logging_enabled": logging.get("Enabled", False),
                })
        return distributions

    def _scan_route53(self):
        r53 = self.session.client("route53", region_name=self.region)
        hosted_zones = []
        records = []

        zones = self._safe_call(lambda: r53.list_hosted_zones()["HostedZones"], default=[])
        for zone in zones:
            hosted_zones.append({
                "id": zone["Id"].split("/")[-1],
                "type": "route53_hosted_zone",
                "region": "global",
                "name": zone["Name"],
                "private": zone.get("Config", {}).get("PrivateZone", False),
                "record_count": zone.get("ResourceRecordSetCount"),
            })

            # Get records for this zone
            zone_records = self._safe_call(
                lambda: r53.list_resource_record_sets(HostedZoneId=zone["Id"])["ResourceRecordSets"],
                default=[],
            )
            for rec in zone_records:
                alias_target = None
                if "AliasTarget" in rec:
                    alias_target = rec["AliasTarget"].get("DNSName")
                records.append({
                    "id": f"{zone['Name']}:{rec['Name']}:{rec['Type']}",
                    "type": "route53_record",
                    "region": "global",
                    "name": rec["Name"],
                    "record_type": rec["Type"],
                    "alias_target": alias_target,
                    "hosted_zone": zone["Name"],
                })

        return hosted_zones, records

    def _scan_transit_gateways(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        tgws = []
        raw = self._safe_call(lambda: ec2.describe_transit_gateways()["TransitGateways"], default=[])
        for tgw in raw:
            name = ""
            for tag in tgw.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            tgws.append({
                "id": tgw["TransitGatewayId"],
                "arn": tgw.get("TransitGatewayArn"),
                "type": "transit_gateway",
                "region": self.region,
                "name": name or tgw["TransitGatewayId"],
                "state": tgw.get("State"),
                "owner_id": tgw.get("OwnerId"),
                "auto_accept_shared": tgw.get("Options", {}).get("AutoAcceptSharedAttachments"),
                "default_route_table_association": tgw.get("Options", {}).get("DefaultRouteTableAssociation"),
            })
        return tgws

    def _scan_vpn_connections(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        vpns = []
        raw = self._safe_call(lambda: ec2.describe_vpn_connections()["VpnConnections"], default=[])
        for vpn in raw:
            name = ""
            for tag in vpn.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            vpns.append({
                "id": vpn["VpnConnectionId"],
                "type": "vpn_connection",
                "region": self.region,
                "name": name or vpn["VpnConnectionId"],
                "state": vpn.get("State"),
                "vpn_type": vpn.get("Type"),
                "transit_gateway_id": vpn.get("TransitGatewayId"),
                "vpn_gateway_id": vpn.get("VpnGatewayId"),
                "customer_gateway_id": vpn.get("CustomerGatewayId"),
                "category": vpn.get("Category"),
            })
        return vpns

    def _scan_vpc_endpoints(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        endpoints = []
        paginator = ec2.get_paginator("describe_vpc_endpoints")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for ep in page.get("VpcEndpoints", []):
                name = ""
                for tag in ep.get("Tags", []):
                    if tag["Key"] == "Name":
                        name = tag["Value"]
                endpoints.append({
                    "id": ep["VpcEndpointId"],
                    "type": "vpc_endpoint",
                    "region": self.region,
                    "name": name or ep["VpcEndpointId"],
                    "service_name": ep.get("ServiceName"),
                    "vpc_id": ep.get("VpcId"),
                    "endpoint_type": ep.get("VpcEndpointType"),
                    "state": ep.get("State"),
                    "private_dns_enabled": ep.get("PrivateDnsEnabled", False),
                })
        return endpoints

    def _scan_direct_connect(self):
        client = self.session.client("directconnect", region_name=self.region)
        connections = []
        raw = self._safe_call(
            lambda: client.describe_connections()["connections"],
            default=[],
        )
        for c in raw:
            connections.append({
                "id": c["connectionId"],
                "type": "direct_connect_connection",
                "region": self.region,
                "name": c.get("connectionName"),
                "state": c.get("connectionState"),
                "bandwidth": c.get("bandwidth"),
                "location": c.get("location"),
                "vlan": c.get("vlan"),
                "partner_name": c.get("partnerName"),
                "has_logical_redundancy": c.get("hasLogicalRedundancy"),
                "encryption_mode": c.get("encryptionMode"),
            })
        return connections

    def _scan_network_firewall(self):
        client = self.session.client("network-firewall", region_name=self.region)
        firewalls = []
        raw = self._safe_call(
            lambda: client.list_firewalls()["Firewalls"],
            default=[],
        )
        for fw in raw:
            info = self._safe_call(
                lambda: client.describe_firewall(FirewallArn=fw["FirewallArn"])["Firewall"],
                default={},
            )
            firewalls.append({
                "arn": fw.get("FirewallArn"),
                "id": fw.get("FirewallName"),
                "type": "network_firewall",
                "region": self.region,
                "name": fw.get("FirewallName"),
                "vpc_id": info.get("VpcId"),
                "policy_arn": info.get("FirewallPolicyArn"),
                "delete_protection": info.get("DeleteProtection", False),
                "subnet_change_protection": info.get("SubnetChangeProtection", False),
            })
        return firewalls

    def _scan_global_accelerator(self):
        client = self.session.client("globalaccelerator", region_name="us-west-2")
        accelerators = []
        raw = self._safe_call(
            lambda: client.list_accelerators()["Accelerators"],
            default=[],
        )
        for a in raw:
            accelerators.append({
                "arn": a.get("AcceleratorArn"),
                "id": a.get("Name"),
                "type": "global_accelerator",
                "region": "global",
                "name": a.get("Name"),
                "status": a.get("Status"),
                "enabled": a.get("Enabled"),
                "dns_name": a.get("DnsName"),
                "ip_address_type": a.get("IpAddressType"),
                "ip_addresses": [ip.get("IpAddress") for s in a.get("IpSets", []) for ip in s.get("IpAddresses", []) if isinstance(ip, dict)] if a.get("IpSets") else [],
            })
        return accelerators
