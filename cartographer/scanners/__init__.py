"""Service scanners for AWS Cartographer."""


class BaseScanner:
    """Base class for service scanners."""

    def __init__(self, session, region):
        self.session = session
        self.region = region

    def scan(self):
        """Scan and return a dict of {service_name: [resources]}."""
        raise NotImplementedError

    def _get_name_tag(self, resource):
        """Extract the Name tag from an AWS resource's Tags list."""
        for tag in resource.get("Tags", []):
            if tag["Key"] == "Name":
                return tag["Value"]
        return ""

    def _safe_call(self, fn, default=None):
        """Call a function, return default on any AWS error."""
        try:
            return fn()
        except Exception:
            return default if default is not None else []
