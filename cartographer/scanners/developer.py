"""Scan developer tools: CodePipeline, CodeBuild, CodeDeploy, CodeCommit, CodeArtifact."""

from cartographer.scanners import BaseScanner


class DeveloperToolsScanner(BaseScanner):
    def scan(self):
        results = {}

        pipelines = self._scan_codepipeline()
        if pipelines:
            results["codepipeline_pipelines"] = pipelines

        projects = self._scan_codebuild()
        if projects:
            results["codebuild_projects"] = projects

        apps = self._scan_codedeploy()
        if apps:
            results["codedeploy_applications"] = apps

        repos = self._scan_codecommit()
        if repos:
            results["codecommit_repositories"] = repos

        return results

    def _scan_codepipeline(self):
        client = self.session.client("codepipeline", region_name=self.region)
        pipelines = []
        raw = self._safe_call(
            lambda: client.list_pipelines()["pipelines"],
            default=[],
        )
        for p in raw:
            name = p["name"]
            info = self._safe_call(
                lambda: client.get_pipeline(name=name)["pipeline"],
                default={},
            )
            state = self._safe_call(
                lambda: client.get_pipeline_state(name=name),
                default={},
            )
            stage_states = state.get("stageStates", [])
            latest_status = stage_states[-1].get("latestExecution", {}).get("status") if stage_states else None

            pipelines.append({
                "id": name,
                "type": "codepipeline_pipeline",
                "region": self.region,
                "name": name,
                "stage_count": len(info.get("stages", [])),
                "role_arn": info.get("roleArn"),
                "latest_status": latest_status,
                "version": p.get("version"),
            })
        return pipelines

    def _scan_codebuild(self):
        client = self.session.client("codebuild", region_name=self.region)
        projects = []
        names = self._safe_call(
            lambda: client.list_projects()["projects"],
            default=[],
        )
        if not names:
            return projects
        described = self._safe_call(
            lambda: client.batch_get_projects(names=names)["projects"],
            default=[],
        )
        for p in described:
            env = p.get("environment", {})
            projects.append({
                "arn": p.get("arn"),
                "id": p["name"],
                "type": "codebuild_project",
                "region": self.region,
                "name": p["name"],
                "source_type": p.get("source", {}).get("type"),
                "compute_type": env.get("computeType"),
                "image": env.get("image"),
                "privileged": env.get("privilegedMode", False),
                "service_role": p.get("serviceRole"),
                "encryption_key": p.get("encryptionKey"),
                "vpc_id": p.get("vpcConfig", {}).get("vpcId"),
            })
        return projects

    def _scan_codedeploy(self):
        client = self.session.client("codedeploy", region_name=self.region)
        applications = []
        raw = self._safe_call(
            lambda: client.list_applications()["applications"],
            default=[],
        )
        if not raw:
            return applications
        described = self._safe_call(
            lambda: client.batch_get_applications(applicationNames=raw)["applicationsInfo"],
            default=[],
        )
        for app in described:
            applications.append({
                "id": app["applicationName"],
                "type": "codedeploy_application",
                "region": self.region,
                "name": app["applicationName"],
                "compute_platform": app.get("computePlatform"),
                "linked_to_github": app.get("linkedToGitHub", False),
            })
        return applications

    def _scan_codecommit(self):
        client = self.session.client("codecommit", region_name=self.region)
        repos = []
        raw = self._safe_call(
            lambda: client.list_repositories()["repositories"],
            default=[],
        )
        for r in raw:
            name = r["repositoryName"]
            info = self._safe_call(
                lambda: client.get_repository(repositoryName=name)["repositoryMetadata"],
                default={},
            )
            repos.append({
                "arn": info.get("Arn"),
                "id": info.get("repositoryId", name),
                "type": "codecommit_repository",
                "region": self.region,
                "name": name,
                "description": info.get("repositoryDescription", ""),
                "default_branch": info.get("defaultBranch"),
                "clone_url_http": info.get("cloneUrlHttp"),
            })
        return repos
