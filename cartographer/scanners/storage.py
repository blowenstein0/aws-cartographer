"""Scan storage services: S3, DynamoDB, RDS, ElastiCache, EFS, Redshift."""

from cartographer.scanners import BaseScanner


class StorageScanner(BaseScanner):
    def scan(self):
        results = {}

        # S3 is global - only scan in us-east-1
        if self.region == "us-east-1":
            buckets = self._scan_s3()
            if buckets:
                results["s3_buckets"] = buckets

        tables = self._scan_dynamodb()
        if tables:
            results["dynamodb_tables"] = tables

        rds_instances = self._scan_rds()
        if rds_instances:
            results["rds_instances"] = rds_instances

        rds_clusters = self._scan_rds_clusters()
        if rds_clusters:
            results["rds_clusters"] = rds_clusters

        cache_clusters = self._scan_elasticache()
        if cache_clusters:
            results["elasticache_clusters"] = cache_clusters

        file_systems = self._scan_efs()
        if file_systems:
            results["efs_file_systems"] = file_systems

        redshift_clusters = self._scan_redshift()
        if redshift_clusters:
            results["redshift_clusters"] = redshift_clusters

        return results

    def _scan_s3(self):
        s3 = self.session.client("s3", region_name=self.region)
        buckets = []
        raw = self._safe_call(lambda: s3.list_buckets()["Buckets"], default=[])
        for b in raw:
            region = self._safe_call(
                lambda: s3.get_bucket_location(Bucket=b["Name"]).get("LocationConstraint") or "us-east-1",
                default="unknown",
            )
            buckets.append({
                "id": b["Name"],
                "arn": f"arn:aws:s3:::{b['Name']}",
                "type": "s3_bucket",
                "region": region,
                "name": b["Name"],
                "created": b.get("CreationDate"),
            })
        return buckets

    def _scan_dynamodb(self):
        ddb = self.session.client("dynamodb", region_name=self.region)
        tables = []
        paginator = ddb.get_paginator("list_tables")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for table_name in page.get("TableNames", []):
                info = self._safe_call(
                    lambda: ddb.describe_table(TableName=table_name)["Table"],
                    default={},
                )
                if info:
                    tables.append({
                        "arn": info.get("TableArn"),
                        "id": table_name,
                        "type": "dynamodb_table",
                        "region": self.region,
                        "name": table_name,
                        "status": info.get("TableStatus"),
                        "item_count": info.get("ItemCount"),
                        "size_bytes": info.get("TableSizeBytes"),
                        "billing_mode": info.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED"),
                        "gsi_count": len(info.get("GlobalSecondaryIndexes", [])),
                        "stream_enabled": bool(info.get("StreamSpecification", {}).get("StreamEnabled")),
                    })
        return tables

    def _scan_rds(self):
        rds = self.session.client("rds", region_name=self.region)
        instances = []
        paginator = rds.get_paginator("describe_db_instances")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for db in page.get("DBInstances", []):
                instances.append({
                    "arn": db["DBInstanceArn"],
                    "id": db["DBInstanceIdentifier"],
                    "type": "rds_instance",
                    "region": self.region,
                    "name": db["DBInstanceIdentifier"],
                    "engine": db.get("Engine"),
                    "engine_version": db.get("EngineVersion"),
                    "instance_class": db.get("DBInstanceClass"),
                    "status": db.get("DBInstanceStatus"),
                    "multi_az": db.get("MultiAZ"),
                    "storage_type": db.get("StorageType"),
                    "allocated_storage": db.get("AllocatedStorage"),
                    "vpc_id": db.get("DBSubnetGroup", {}).get("VpcId"),
                    "security_groups": [sg["VpcSecurityGroupId"] for sg in db.get("VpcSecurityGroups", [])],
                })
        return instances

    def _scan_rds_clusters(self):
        rds = self.session.client("rds", region_name=self.region)
        clusters = []
        paginator = rds.get_paginator("describe_db_clusters")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("DBClusters", []):
                clusters.append({
                    "arn": c["DBClusterArn"],
                    "id": c["DBClusterIdentifier"],
                    "type": "rds_cluster",
                    "region": self.region,
                    "name": c["DBClusterIdentifier"],
                    "engine": c.get("Engine"),
                    "engine_version": c.get("EngineVersion"),
                    "status": c.get("Status"),
                    "members": [m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])],
                })
        return clusters

    def _scan_elasticache(self):
        ec = self.session.client("elasticache", region_name=self.region)
        clusters = []
        paginator = ec.get_paginator("describe_cache_clusters")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("CacheClusters", []):
                clusters.append({
                    "arn": c.get("ARN"),
                    "id": c["CacheClusterId"],
                    "type": "elasticache_cluster",
                    "region": self.region,
                    "name": c["CacheClusterId"],
                    "engine": c.get("Engine"),
                    "engine_version": c.get("EngineVersion"),
                    "node_type": c.get("CacheNodeType"),
                    "num_nodes": c.get("NumCacheNodes"),
                    "status": c.get("CacheClusterStatus"),
                })
        return clusters

    def _scan_efs(self):
        efs = self.session.client("efs", region_name=self.region)
        file_systems = []
        raw = self._safe_call(lambda: efs.describe_file_systems()["FileSystems"], default=[])
        for fs in raw:
            name = ""
            for tag in fs.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
            file_systems.append({
                "id": fs["FileSystemId"],
                "arn": fs.get("FileSystemArn"),
                "type": "efs_file_system",
                "region": self.region,
                "name": name or fs["FileSystemId"],
                "size_bytes": fs.get("SizeInBytes", {}).get("Value"),
                "lifecycle_state": fs.get("LifeCycleState"),
                "performance_mode": fs.get("PerformanceMode"),
            })
        return file_systems

    def _scan_redshift(self):
        rs = self.session.client("redshift", region_name=self.region)
        clusters = []
        paginator = rs.get_paginator("describe_clusters")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("Clusters", []):
                clusters.append({
                    "id": c["ClusterIdentifier"],
                    "type": "redshift_cluster",
                    "region": self.region,
                    "name": c["ClusterIdentifier"],
                    "node_type": c.get("NodeType"),
                    "number_of_nodes": c.get("NumberOfNodes"),
                    "status": c.get("ClusterStatus"),
                    "db_name": c.get("DBName"),
                    "vpc_id": c.get("VpcId"),
                })
        return clusters
