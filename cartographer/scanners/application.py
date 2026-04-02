"""Scan application services: AppSync, Cognito, MQ, CloudFormation, Elastic Beanstalk, App Runner, Amplify."""

from cartographer.scanners import BaseScanner


class ApplicationScanner(BaseScanner):
    def scan(self):
        results = {}

        appsync = self._scan_appsync()
        if appsync:
            results["appsync_apis"] = appsync

        user_pools = self._scan_cognito_user_pools()
        if user_pools:
            results["cognito_user_pools"] = user_pools

        identity_pools = self._scan_cognito_identity_pools()
        if identity_pools:
            results["cognito_identity_pools"] = identity_pools

        mq_brokers = self._scan_mq()
        if mq_brokers:
            results["mq_brokers"] = mq_brokers

        cfn_stacks = self._scan_cloudformation()
        if cfn_stacks:
            results["cloudformation_stacks"] = cfn_stacks

        beanstalk = self._scan_elastic_beanstalk()
        if beanstalk:
            results["beanstalk_environments"] = beanstalk

        apprunner = self._scan_app_runner()
        if apprunner:
            results["apprunner_services"] = apprunner

        amplify = self._scan_amplify()
        if amplify:
            results["amplify_apps"] = amplify

        return results

    def _scan_appsync(self):
        client = self.session.client("appsync", region_name=self.region)
        apis = []
        raw = self._safe_call(
            lambda: client.list_graphql_apis()["graphqlApis"],
            default=[],
        )
        for api in raw:
            apis.append({
                "arn": api.get("arn"),
                "id": api["apiId"],
                "type": "appsync_api",
                "region": self.region,
                "name": api.get("name"),
                "auth_type": api.get("authenticationType"),
                "log_config": bool(api.get("logConfig")),
                "xray_enabled": api.get("xrayEnabled", False),
                "waf_web_acl_arn": api.get("wafWebAclArn", ""),
                "uris": api.get("uris", {}),
            })
        return apis

    def _scan_cognito_user_pools(self):
        client = self.session.client("cognito-idp", region_name=self.region)
        pools = []
        paginator = client.get_paginator("list_user_pools")
        for page in self._safe_call(lambda: paginator.paginate(MaxResults=60), default=[]):
            for pool in page.get("UserPools", []):
                info = self._safe_call(
                    lambda: client.describe_user_pool(UserPoolId=pool["Id"])["UserPool"],
                    default={},
                )
                mfa = info.get("MfaConfiguration", "OFF")
                policies = info.get("Policies", {}).get("PasswordPolicy", {})
                pools.append({
                    "arn": info.get("Arn"),
                    "id": pool["Id"],
                    "type": "cognito_user_pool",
                    "region": self.region,
                    "name": pool.get("Name"),
                    "status": info.get("Status"),
                    "mfa_configuration": mfa,
                    "estimated_users": info.get("EstimatedNumberOfUsers", 0),
                    "deletion_protection": info.get("DeletionProtection", "INACTIVE"),
                    "min_password_length": policies.get("MinimumLength", 0),
                })
        return pools

    def _scan_cognito_identity_pools(self):
        client = self.session.client("cognito-identity", region_name=self.region)
        pools = []
        raw = self._safe_call(
            lambda: client.list_identity_pools(MaxResults=60)["IdentityPools"],
            default=[],
        )
        for pool in raw:
            info = self._safe_call(
                lambda: client.describe_identity_pool(IdentityPoolId=pool["IdentityPoolId"]),
                default={},
            )
            pools.append({
                "id": pool["IdentityPoolId"],
                "type": "cognito_identity_pool",
                "region": self.region,
                "name": pool.get("IdentityPoolName"),
                "allow_unauthenticated": info.get("AllowUnauthenticatedIdentities", False),
                "provider_count": len(info.get("CognitoIdentityProviders", [])),
            })
        return pools

    def _scan_mq(self):
        client = self.session.client("mq", region_name=self.region)
        brokers = []
        raw = self._safe_call(
            lambda: client.list_brokers()["BrokerSummaries"],
            default=[],
        )
        for b in raw:
            brokers.append({
                "arn": b.get("BrokerArn"),
                "id": b["BrokerId"],
                "type": "mq_broker",
                "region": self.region,
                "name": b.get("BrokerName"),
                "engine_type": b.get("EngineType"),
                "deployment_mode": b.get("DeploymentMode"),
                "host_instance_type": b.get("HostInstanceType"),
                "broker_state": b.get("BrokerState"),
            })
        return brokers

    def _scan_cloudformation(self):
        client = self.session.client("cloudformation", region_name=self.region)
        stacks = []
        paginator = client.get_paginator("describe_stacks")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for s in page.get("Stacks", []):
                stacks.append({
                    "arn": s.get("StackId"),
                    "id": s["StackName"],
                    "type": "cloudformation_stack",
                    "region": self.region,
                    "name": s["StackName"],
                    "status": s.get("StackStatus"),
                    "description": s.get("Description", ""),
                    "drift_status": s.get("DriftInformation", {}).get("StackDriftStatus"),
                    "termination_protection": s.get("EnableTerminationProtection", False),
                    "role_arn": s.get("RoleARN"),
                    "tags": {t["Key"]: t["Value"] for t in s.get("Tags", [])},
                })
        return stacks

    def _scan_elastic_beanstalk(self):
        client = self.session.client("elasticbeanstalk", region_name=self.region)
        environments = []
        raw = self._safe_call(
            lambda: client.describe_environments()["Environments"],
            default=[],
        )
        for env in raw:
            if env.get("Status") == "Terminated":
                continue
            environments.append({
                "arn": env.get("EnvironmentArn"),
                "id": env["EnvironmentId"],
                "type": "beanstalk_environment",
                "region": self.region,
                "name": env.get("EnvironmentName"),
                "application": env.get("ApplicationName"),
                "platform": env.get("PlatformArn"),
                "status": env.get("Status"),
                "health": env.get("Health"),
                "health_status": env.get("HealthStatus"),
                "tier": env.get("Tier", {}).get("Name"),
                "solution_stack": env.get("SolutionStackName"),
            })
        return environments

    def _scan_app_runner(self):
        client = self.session.client("apprunner", region_name=self.region)
        services = []
        raw = self._safe_call(
            lambda: client.list_services()["ServiceSummaryList"],
            default=[],
        )
        for svc in raw:
            services.append({
                "arn": svc.get("ServiceArn"),
                "id": svc["ServiceId"],
                "type": "apprunner_service",
                "region": self.region,
                "name": svc.get("ServiceName"),
                "status": svc.get("Status"),
                "service_url": svc.get("ServiceUrl"),
            })
        return services

    def _scan_amplify(self):
        client = self.session.client("amplify", region_name=self.region)
        apps = []
        raw = self._safe_call(
            lambda: client.list_apps()["apps"],
            default=[],
        )
        for app in raw:
            apps.append({
                "arn": app.get("appArn"),
                "id": app["appId"],
                "type": "amplify_app",
                "region": self.region,
                "name": app.get("name"),
                "repository": app.get("repository", ""),
                "platform": app.get("platform"),
                "default_domain": app.get("defaultDomain"),
            })
        return apps
