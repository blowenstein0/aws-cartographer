"""Scan ML services: SageMaker endpoints, notebooks, models, training jobs."""

from cartographer.scanners import BaseScanner


class MLScanner(BaseScanner):
    def scan(self):
        results = {}

        endpoints = self._scan_sagemaker_endpoints()
        if endpoints:
            results["sagemaker_endpoints"] = endpoints

        notebooks = self._scan_sagemaker_notebooks()
        if notebooks:
            results["sagemaker_notebooks"] = notebooks

        models = self._scan_sagemaker_models()
        if models:
            results["sagemaker_models"] = models

        return results

    def _scan_sagemaker_endpoints(self):
        client = self.session.client("sagemaker", region_name=self.region)
        endpoints = []
        paginator = client.get_paginator("list_endpoints")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for ep in page.get("Endpoints", []):
                info = self._safe_call(
                    lambda: client.describe_endpoint(EndpointName=ep["EndpointName"]),
                    default={},
                )
                endpoints.append({
                    "arn": ep.get("EndpointArn"),
                    "id": ep["EndpointName"],
                    "type": "sagemaker_endpoint",
                    "region": self.region,
                    "name": ep["EndpointName"],
                    "status": ep.get("EndpointStatus"),
                    "instance_type": info.get("ProductionVariants", [{}])[0].get("InstanceType") if info.get("ProductionVariants") else None,
                    "instance_count": info.get("ProductionVariants", [{}])[0].get("CurrentInstanceCount") if info.get("ProductionVariants") else None,
                })
        return endpoints

    def _scan_sagemaker_notebooks(self):
        client = self.session.client("sagemaker", region_name=self.region)
        notebooks = []
        paginator = client.get_paginator("list_notebook_instances")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for nb in page.get("NotebookInstances", []):
                notebooks.append({
                    "arn": nb.get("NotebookInstanceArn"),
                    "id": nb["NotebookInstanceName"],
                    "type": "sagemaker_notebook",
                    "region": self.region,
                    "name": nb["NotebookInstanceName"],
                    "status": nb.get("NotebookInstanceStatus"),
                    "instance_type": nb.get("InstanceType"),
                    "direct_internet_access": nb.get("DirectInternetAccess"),
                    "root_access": nb.get("RootAccess"),
                    "volume_size_gb": nb.get("VolumeSizeInGB"),
                    "subnet_id": nb.get("SubnetId"),
                })
        return notebooks

    def _scan_sagemaker_models(self):
        client = self.session.client("sagemaker", region_name=self.region)
        models = []
        paginator = client.get_paginator("list_models")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for m in page.get("Models", []):
                models.append({
                    "arn": m.get("ModelArn"),
                    "id": m["ModelName"],
                    "type": "sagemaker_model",
                    "region": self.region,
                    "name": m["ModelName"],
                })
        return models
