"""Scan compute services: EC2, Lambda, ECS, EKS, Batch, ASG, EBS, Elastic IP, Lightsail."""

from cartographer.scanners import BaseScanner


class ComputeScanner(BaseScanner):
    def scan(self):
        results = {}

        ec2_instances = self._scan_ec2()
        if ec2_instances:
            results["ec2_instances"] = ec2_instances

        lambda_functions = self._scan_lambda()
        if lambda_functions:
            results["lambda_functions"] = lambda_functions

        ecs_clusters, ecs_services = self._scan_ecs()
        if ecs_clusters:
            results["ecs_clusters"] = ecs_clusters
        if ecs_services:
            results["ecs_services"] = ecs_services

        eks_clusters = self._scan_eks()
        if eks_clusters:
            results["eks_clusters"] = eks_clusters

        batch_envs = self._scan_batch()
        if batch_envs:
            results["batch_compute_environments"] = batch_envs

        asgs = self._scan_auto_scaling_groups()
        if asgs:
            results["auto_scaling_groups"] = asgs

        ebs_volumes = self._scan_ebs_volumes()
        if ebs_volumes:
            results["ebs_volumes"] = ebs_volumes

        eips = self._scan_elastic_ips()
        if eips:
            results["elastic_ips"] = eips

        lightsail = self._scan_lightsail()
        if lightsail:
            results["lightsail_instances"] = lightsail

        return results

    def _scan_ec2(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        instances = []
        paginator = ec2.get_paginator("describe_instances")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for reservation in page.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    name = ""
                    for tag in inst.get("Tags", []):
                        if tag["Key"] == "Name":
                            name = tag["Value"]
                    instances.append({
                        "id": inst["InstanceId"],
                        "type": "ec2_instance",
                        "region": self.region,
                        "name": name,
                        "instance_type": inst.get("InstanceType"),
                        "state": inst.get("State", {}).get("Name"),
                        "vpc_id": inst.get("VpcId"),
                        "subnet_id": inst.get("SubnetId"),
                        "security_groups": [sg["GroupId"] for sg in inst.get("SecurityGroups", [])],
                        "iam_role": inst.get("IamInstanceProfile", {}).get("Arn"),
                        "public_ip": inst.get("PublicIpAddress"),
                        "private_ip": inst.get("PrivateIpAddress"),
                        "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
                    })
        return instances

    def _scan_lambda(self):
        lam = self.session.client("lambda", region_name=self.region)
        functions = []
        paginator = lam.get_paginator("list_functions")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for fn in page.get("Functions", []):
                # Get event source mappings
                event_source_arns = []
                esm_pages = self._safe_call(
                    lambda: lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn["FunctionArn"]),
                    default=[],
                )
                for esm_page in esm_pages:
                    for esm in esm_page.get("EventSourceMappings", []):
                        event_source_arns.append(esm.get("EventSourceArn", ""))

                dlq_arn = fn.get("DeadLetterConfig", {}).get("TargetArn", "")
                architectures = fn.get("Architectures", ["x86_64"])
                reserved = fn.get("ReservedConcurrentExecutions")

                functions.append({
                    "arn": fn["FunctionArn"],
                    "id": fn["FunctionName"],
                    "type": "lambda_function",
                    "region": self.region,
                    "name": fn["FunctionName"],
                    "runtime": fn.get("Runtime"),
                    "memory": fn.get("MemorySize"),
                    "timeout": fn.get("Timeout"),
                    "handler": fn.get("Handler"),
                    "role": fn.get("Role"),
                    "layers": [l["Arn"] for l in fn.get("Layers", [])],
                    "vpc_config": fn.get("VpcConfig"),
                    "event_source_arns": event_source_arns,
                    "dlq_arn": dlq_arn,
                    "architectures": architectures,
                    "reserved_concurrency": reserved,
                })
        return functions

    def _scan_ecs(self):
        ecs = self.session.client("ecs", region_name=self.region)
        clusters = []
        services = []

        cluster_arns = self._safe_call(lambda: ecs.list_clusters()["clusterArns"], default=[])
        if not cluster_arns:
            return clusters, services

        described = self._safe_call(lambda: ecs.describe_clusters(clusters=cluster_arns)["clusters"], default=[])
        for c in described:
            clusters.append({
                "arn": c["clusterArn"],
                "id": c["clusterName"],
                "type": "ecs_cluster",
                "region": self.region,
                "name": c["clusterName"],
                "status": c.get("status"),
                "running_tasks": c.get("runningTasksCount", 0),
                "active_services": c.get("activeServicesCount", 0),
                "capacity_providers": c.get("capacityProviders", []),
            })

            # Scan services in each cluster
            svc_arns = self._safe_call(
                lambda: ecs.list_services(cluster=c["clusterArn"])["serviceArns"],
                default=[],
            )
            if svc_arns:
                described_svcs = self._safe_call(
                    lambda: ecs.describe_services(cluster=c["clusterArn"], services=svc_arns)["services"],
                    default=[],
                )
                for svc in described_svcs:
                    services.append({
                        "arn": svc["serviceArn"],
                        "id": svc["serviceName"],
                        "type": "ecs_service",
                        "region": self.region,
                        "name": svc["serviceName"],
                        "cluster": c["clusterName"],
                        "desired_count": svc.get("desiredCount"),
                        "running_count": svc.get("runningCount"),
                        "launch_type": svc.get("launchType"),
                        "task_definition": svc.get("taskDefinition"),
                        "load_balancer_arns": [
                            lb.get("targetGroupArn", "") for lb in svc.get("loadBalancers", [])
                        ],
                    })

        return clusters, services

    def _scan_eks(self):
        eks = self.session.client("eks", region_name=self.region)
        clusters = []

        cluster_names = self._safe_call(lambda: eks.list_clusters()["clusters"], default=[])
        for name in cluster_names:
            info = self._safe_call(lambda: eks.describe_cluster(name=name)["cluster"], default={})
            if info:
                clusters.append({
                    "arn": info.get("arn"),
                    "id": name,
                    "type": "eks_cluster",
                    "region": self.region,
                    "name": name,
                    "version": info.get("version"),
                    "status": info.get("status"),
                    "endpoint": info.get("endpoint"),
                    "role_arn": info.get("roleArn"),
                    "vpc_config": info.get("resourcesVpcConfig"),
                })
        return clusters

    def _scan_batch(self):
        batch = self.session.client("batch", region_name=self.region)
        envs = []

        ce_list = self._safe_call(
            lambda: batch.describe_compute_environments()["computeEnvironments"],
            default=[],
        )
        for ce in ce_list:
            envs.append({
                "arn": ce["computeEnvironmentArn"],
                "id": ce["computeEnvironmentName"],
                "type": "batch_compute_environment",
                "region": self.region,
                "name": ce["computeEnvironmentName"],
                "state": ce.get("state"),
                "compute_type": ce.get("type"),
            })
        return envs

    def _scan_auto_scaling_groups(self):
        asg = self.session.client("autoscaling", region_name=self.region)
        groups = []
        paginator = asg.get_paginator("describe_auto_scaling_groups")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for g in page.get("AutoScalingGroups", []):
                groups.append({
                    "arn": g.get("AutoScalingGroupARN"),
                    "id": g["AutoScalingGroupName"],
                    "type": "auto_scaling_group",
                    "region": self.region,
                    "name": g["AutoScalingGroupName"],
                    "min_size": g.get("MinSize"),
                    "max_size": g.get("MaxSize"),
                    "desired_capacity": g.get("DesiredCapacity"),
                    "instance_count": len(g.get("Instances", [])),
                    "health_check_type": g.get("HealthCheckType"),
                    "launch_template": g.get("LaunchTemplate", {}).get("LaunchTemplateName"),
                    "azs": g.get("AvailabilityZones", []),
                    "target_group_arns": g.get("TargetGroupARNs", []),
                    "load_balancer_names": g.get("LoadBalancerNames", []),
                })
        return groups

    def _scan_ebs_volumes(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        volumes = []
        paginator = ec2.get_paginator("describe_volumes")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for v in page.get("Volumes", []):
                name = ""
                for tag in v.get("Tags", []):
                    if tag["Key"] == "Name":
                        name = tag["Value"]
                attachments = v.get("Attachments", [])
                volumes.append({
                    "id": v["VolumeId"],
                    "type": "ebs_volume",
                    "region": self.region,
                    "name": name or v["VolumeId"],
                    "size_gb": v.get("Size"),
                    "volume_type": v.get("VolumeType"),
                    "state": v.get("State"),
                    "encrypted": v.get("Encrypted", False),
                    "iops": v.get("Iops"),
                    "az": v.get("AvailabilityZone"),
                    "attached_to": attachments[0].get("InstanceId") if attachments else None,
                    "snapshot_id": v.get("SnapshotId"),
                })
        return volumes

    def _scan_elastic_ips(self):
        ec2 = self.session.client("ec2", region_name=self.region)
        eips = []
        raw = self._safe_call(lambda: ec2.describe_addresses()["Addresses"], default=[])
        for addr in raw:
            name = ""
            for tag in addr.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            eips.append({
                "id": addr.get("AllocationId", addr.get("PublicIp")),
                "type": "elastic_ip",
                "region": self.region,
                "name": name or addr.get("PublicIp", ""),
                "public_ip": addr.get("PublicIp"),
                "associated": bool(addr.get("AssociationId")),
                "instance_id": addr.get("InstanceId"),
                "network_interface_id": addr.get("NetworkInterfaceId"),
            })
        return eips

    def _scan_lightsail(self):
        client = self.session.client("lightsail", region_name=self.region)
        instances = []
        raw = self._safe_call(
            lambda: client.get_instances()["instances"],
            default=[],
        )
        for inst in raw:
            instances.append({
                "arn": inst.get("arn"),
                "id": inst["name"],
                "type": "lightsail_instance",
                "region": self.region,
                "name": inst["name"],
                "blueprint_id": inst.get("blueprintId"),
                "bundle_id": inst.get("bundleId"),
                "state": inst.get("state", {}).get("name"),
                "public_ip": inst.get("publicIpAddress"),
                "private_ip": inst.get("privateIpAddress"),
                "is_static_ip": inst.get("isStaticIp", False),
            })
        return instances
