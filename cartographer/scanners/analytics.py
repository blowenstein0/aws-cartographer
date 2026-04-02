"""Scan analytics services: Glue, Athena, MSK, EMR, Kinesis Firehose, QuickSight, Lake Formation, Data Pipeline."""

from cartographer.scanners import BaseScanner


class AnalyticsScanner(BaseScanner):
    def scan(self):
        results = {}

        glue_dbs = self._scan_glue_databases()
        if glue_dbs:
            results["glue_databases"] = glue_dbs

        glue_jobs = self._scan_glue_jobs()
        if glue_jobs:
            results["glue_jobs"] = glue_jobs

        glue_crawlers = self._scan_glue_crawlers()
        if glue_crawlers:
            results["glue_crawlers"] = glue_crawlers

        athena_wgs = self._scan_athena()
        if athena_wgs:
            results["athena_workgroups"] = athena_wgs

        msk = self._scan_msk()
        if msk:
            results["msk_clusters"] = msk

        emr = self._scan_emr()
        if emr:
            results["emr_clusters"] = emr

        firehose = self._scan_kinesis_firehose()
        if firehose:
            results["kinesis_firehose_streams"] = firehose

        return results

    def _scan_glue_databases(self):
        client = self.session.client("glue", region_name=self.region)
        databases = []
        paginator = client.get_paginator("get_databases")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for db in page.get("DatabaseList", []):
                databases.append({
                    "id": db["Name"],
                    "type": "glue_database",
                    "region": self.region,
                    "name": db["Name"],
                    "catalog_id": db.get("CatalogId"),
                    "description": db.get("Description", ""),
                    "location_uri": db.get("LocationUri", ""),
                })
        return databases

    def _scan_glue_jobs(self):
        client = self.session.client("glue", region_name=self.region)
        jobs = []
        paginator = client.get_paginator("get_jobs")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for job in page.get("Jobs", []):
                jobs.append({
                    "id": job["Name"],
                    "type": "glue_job",
                    "region": self.region,
                    "name": job["Name"],
                    "role": job.get("Role"),
                    "glue_version": job.get("GlueVersion"),
                    "worker_type": job.get("WorkerType"),
                    "num_workers": job.get("NumberOfWorkers"),
                    "max_retries": job.get("MaxRetries"),
                    "timeout": job.get("Timeout"),
                    "command_name": job.get("Command", {}).get("Name"),
                })
        return jobs

    def _scan_glue_crawlers(self):
        client = self.session.client("glue", region_name=self.region)
        crawlers = []
        paginator = client.get_paginator("get_crawlers")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("Crawlers", []):
                crawlers.append({
                    "id": c["Name"],
                    "type": "glue_crawler",
                    "region": self.region,
                    "name": c["Name"],
                    "role": c.get("Role"),
                    "database_name": c.get("DatabaseName"),
                    "state": c.get("State"),
                    "schedule": c.get("Schedule", {}).get("ScheduleExpression"),
                    "last_crawl_status": c.get("LastCrawl", {}).get("Status"),
                })
        return crawlers

    def _scan_athena(self):
        client = self.session.client("athena", region_name=self.region)
        workgroups = []
        raw = self._safe_call(
            lambda: client.list_work_groups()["WorkGroups"],
            default=[],
        )
        for wg in raw:
            name = wg["Name"]
            info = self._safe_call(
                lambda: client.get_work_group(WorkGroup=name)["WorkGroup"],
                default={},
            )
            config = info.get("Configuration", {})
            result_config = config.get("ResultConfiguration", {})
            workgroups.append({
                "id": name,
                "type": "athena_workgroup",
                "region": self.region,
                "name": name,
                "state": wg.get("State"),
                "description": wg.get("Description", ""),
                "enforce_config": config.get("EnforceWorkGroupConfiguration", False),
                "output_location": result_config.get("OutputLocation", ""),
                "encryption": result_config.get("EncryptionConfiguration", {}).get("EncryptionOption"),
            })
        return workgroups

    def _scan_msk(self):
        client = self.session.client("kafka", region_name=self.region)
        clusters = []
        paginator = client.get_paginator("list_clusters_v2")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("ClusterInfoList", []):
                provisioned = c.get("Provisioned", {})
                clusters.append({
                    "arn": c.get("ClusterArn"),
                    "id": c["ClusterName"],
                    "type": "msk_cluster",
                    "region": self.region,
                    "name": c["ClusterName"],
                    "cluster_type": c.get("ClusterType"),
                    "state": c.get("State"),
                    "kafka_version": provisioned.get("CurrentBrokerSoftwareInfo", {}).get("KafkaVersion"),
                    "broker_count": provisioned.get("NumberOfBrokerNodes"),
                    "instance_type": provisioned.get("BrokerNodeGroupInfo", {}).get("InstanceType"),
                    "encrypted_in_transit": provisioned.get("EncryptionInfo", {}).get("EncryptionInTransit", {}).get("ClientBroker"),
                })
        return clusters

    def _scan_emr(self):
        client = self.session.client("emr", region_name=self.region)
        clusters = []
        raw = self._safe_call(
            lambda: client.list_clusters(ClusterStates=["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"])["Clusters"],
            default=[],
        )
        for c in raw:
            info = self._safe_call(
                lambda: client.describe_cluster(ClusterId=c["Id"])["Cluster"],
                default={},
            )
            clusters.append({
                "arn": info.get("ClusterArn"),
                "id": c["Id"],
                "type": "emr_cluster",
                "region": self.region,
                "name": c.get("Name"),
                "state": c.get("Status", {}).get("State"),
                "release_label": info.get("ReleaseLabel"),
                "applications": [a["Name"] for a in info.get("Applications", [])],
                "instance_count": info.get("InstanceCollectionType"),
                "auto_terminate": info.get("AutoTerminate", False),
                "termination_protected": info.get("TerminationProtected", False),
                "log_uri": info.get("LogUri"),
            })
        return clusters

    def _scan_kinesis_firehose(self):
        client = self.session.client("firehose", region_name=self.region)
        streams = []
        raw = self._safe_call(
            lambda: client.list_delivery_streams()["DeliveryStreamNames"],
            default=[],
        )
        for name in raw:
            info = self._safe_call(
                lambda: client.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"],
                default={},
            )
            streams.append({
                "arn": info.get("DeliveryStreamARN"),
                "id": name,
                "type": "kinesis_firehose_stream",
                "region": self.region,
                "name": name,
                "status": info.get("DeliveryStreamStatus"),
                "stream_type": info.get("DeliveryStreamType"),
                "source": info.get("Source", {}).get("KinesisStreamSourceDescription", {}).get("KinesisStreamARN"),
                "encrypted": info.get("DeliveryStreamEncryptionConfiguration", {}).get("Status") == "ENABLED",
            })
        return streams
