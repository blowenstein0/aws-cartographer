"""Scan database services: OpenSearch, Neptune, DocumentDB, MemoryDB, DAX, QLDB, Timestream, Keyspaces."""

from cartographer.scanners import BaseScanner


class DatabaseScanner(BaseScanner):
    def scan(self):
        results = {}

        opensearch = self._scan_opensearch()
        if opensearch:
            results["opensearch_domains"] = opensearch

        neptune = self._scan_neptune()
        if neptune:
            results["neptune_clusters"] = neptune

        docdb = self._scan_documentdb()
        if docdb:
            results["documentdb_clusters"] = docdb

        memorydb = self._scan_memorydb()
        if memorydb:
            results["memorydb_clusters"] = memorydb

        dax = self._scan_dax()
        if dax:
            results["dax_clusters"] = dax

        qldb = self._scan_qldb()
        if qldb:
            results["qldb_ledgers"] = qldb

        timestream = self._scan_timestream()
        if timestream:
            results["timestream_databases"] = timestream

        keyspaces = self._scan_keyspaces()
        if keyspaces:
            results["keyspaces_keyspaces"] = keyspaces

        return results

    def _scan_opensearch(self):
        client = self.session.client("opensearch", region_name=self.region)
        domains = []
        names = self._safe_call(
            lambda: [d["DomainName"] for d in client.list_domain_names().get("DomainNames", [])],
            default=[],
        )
        if not names:
            return domains
        described = self._safe_call(
            lambda: client.describe_domains(DomainNames=names)["DomainStatusList"],
            default=[],
        )
        for d in described:
            domains.append({
                "arn": d.get("ARN"),
                "id": d["DomainName"],
                "type": "opensearch_domain",
                "region": self.region,
                "name": d["DomainName"],
                "engine_version": d.get("EngineVersion"),
                "instance_type": d.get("ClusterConfig", {}).get("InstanceType"),
                "instance_count": d.get("ClusterConfig", {}).get("InstanceCount"),
                "dedicated_master": d.get("ClusterConfig", {}).get("DedicatedMasterEnabled", False),
                "zone_awareness": d.get("ClusterConfig", {}).get("ZoneAwarenessEnabled", False),
                "encrypted_at_rest": d.get("EncryptionAtRestOptions", {}).get("Enabled", False),
                "node_to_node_encryption": d.get("NodeToNodeEncryptionOptions", {}).get("Enabled", False),
                "vpc_id": d.get("VPCOptions", {}).get("VPCId"),
                "endpoint": d.get("Endpoint") or d.get("Endpoints", {}).get("vpc"),
            })
        return domains

    def _scan_neptune(self):
        client = self.session.client("neptune", region_name=self.region)
        clusters = []
        paginator = client.get_paginator("describe_db_clusters")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("DBClusters", []):
                if c.get("Engine") != "neptune":
                    continue
                clusters.append({
                    "arn": c.get("DBClusterArn"),
                    "id": c["DBClusterIdentifier"],
                    "type": "neptune_cluster",
                    "region": self.region,
                    "name": c["DBClusterIdentifier"],
                    "engine_version": c.get("EngineVersion"),
                    "status": c.get("Status"),
                    "multi_az": c.get("MultiAZ", False),
                    "encrypted": c.get("StorageEncrypted", False),
                    "deletion_protection": c.get("DeletionProtection", False),
                    "backup_retention": c.get("BackupRetentionPeriod", 0),
                    "members": [m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])],
                })
        return clusters

    def _scan_documentdb(self):
        client = self.session.client("docdb", region_name=self.region)
        clusters = []
        paginator = client.get_paginator("describe_db_clusters")
        for page in self._safe_call(lambda: paginator.paginate(), default=[]):
            for c in page.get("DBClusters", []):
                if "docdb" not in c.get("Engine", ""):
                    continue
                clusters.append({
                    "arn": c.get("DBClusterArn"),
                    "id": c["DBClusterIdentifier"],
                    "type": "documentdb_cluster",
                    "region": self.region,
                    "name": c["DBClusterIdentifier"],
                    "engine_version": c.get("EngineVersion"),
                    "status": c.get("Status"),
                    "encrypted": c.get("StorageEncrypted", False),
                    "deletion_protection": c.get("DeletionProtection", False),
                    "backup_retention": c.get("BackupRetentionPeriod", 0),
                    "members": [m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])],
                })
        return clusters

    def _scan_memorydb(self):
        client = self.session.client("memorydb", region_name=self.region)
        clusters = []
        raw = self._safe_call(
            lambda: client.describe_clusters()["Clusters"],
            default=[],
        )
        for c in raw:
            clusters.append({
                "arn": c.get("ARN"),
                "id": c["Name"],
                "type": "memorydb_cluster",
                "region": self.region,
                "name": c["Name"],
                "node_type": c.get("NodeType"),
                "status": c.get("Status"),
                "num_shards": c.get("NumberOfShards"),
                "tls_enabled": c.get("TLSEnabled", False),
                "snapshot_retention": c.get("SnapshotRetentionLimit", 0),
                "engine_version": c.get("EngineVersion"),
            })
        return clusters

    def _scan_dax(self):
        client = self.session.client("dax", region_name=self.region)
        clusters = []
        raw = self._safe_call(
            lambda: client.describe_clusters()["Clusters"],
            default=[],
        )
        for c in raw:
            clusters.append({
                "arn": c.get("ClusterArn"),
                "id": c["ClusterName"],
                "type": "dax_cluster",
                "region": self.region,
                "name": c["ClusterName"],
                "node_type": c.get("NodeType"),
                "status": c.get("Status"),
                "total_nodes": c.get("TotalNodes"),
                "active_nodes": c.get("ActiveNodes"),
                "encrypted": c.get("SSEDescription", {}).get("Status") == "ENABLED",
            })
        return clusters

    def _scan_qldb(self):
        client = self.session.client("qldb", region_name=self.region)
        ledgers = []
        raw = self._safe_call(
            lambda: client.list_ledgers()["Ledgers"],
            default=[],
        )
        for l in raw:
            info = self._safe_call(
                lambda: client.describe_ledger(Name=l["Name"]),
                default={},
            )
            ledgers.append({
                "arn": info.get("Arn"),
                "id": l["Name"],
                "type": "qldb_ledger",
                "region": self.region,
                "name": l["Name"],
                "state": l.get("State"),
                "deletion_protection": info.get("DeletionProtection", False),
                "encrypted": info.get("EncryptionDescription", {}).get("KmsKeyArn") is not None,
            })
        return ledgers

    def _scan_timestream(self):
        client = self.session.client("timestream-write", region_name=self.region)
        databases = []
        raw = self._safe_call(
            lambda: client.list_databases()["Databases"],
            default=[],
        )
        for db in raw:
            table_count = 0
            tables = self._safe_call(
                lambda: client.list_tables(DatabaseName=db["DatabaseName"])["Tables"],
                default=[],
            )
            table_count = len(tables)
            databases.append({
                "arn": db.get("Arn"),
                "id": db["DatabaseName"],
                "type": "timestream_database",
                "region": self.region,
                "name": db["DatabaseName"],
                "table_count": table_count,
                "kms_key_id": db.get("KmsKeyId"),
            })
        return databases

    def _scan_keyspaces(self):
        client = self.session.client("keyspaces", region_name=self.region)
        keyspaces = []
        raw = self._safe_call(
            lambda: client.list_keyspaces()["keyspaces"],
            default=[],
        )
        for ks in raw:
            name = ks["keyspaceName"]
            if name.startswith("system"):
                continue
            table_count = len(self._safe_call(
                lambda: client.list_tables(keyspaceName=name)["tables"],
                default=[],
            ))
            keyspaces.append({
                "arn": ks.get("resourceArn"),
                "id": name,
                "type": "keyspaces_keyspace",
                "region": self.region,
                "name": name,
                "table_count": table_count,
            })
        return keyspaces
