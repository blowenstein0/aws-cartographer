"""Tests for DiagramGenerator."""

import pytest
from unittest.mock import patch, MagicMock

from cartographer.diagram import DiagramGenerator, SERVICE_NODE_MAP, CATEGORY_MAP, RELATIONSHIP_COLORS


class TestDiagramGenerator:
    def _make_inventory(self, **overrides):
        base = {
            "account_id": "123456789012",
            "scan_timestamp": "2024-01-15T10:00:00",
            "regions_scanned": ["us-east-1"],
            "services": {},
            "relationships": [],
        }
        base.update(overrides)
        return base

    def test_init(self):
        inv = self._make_inventory()
        gen = DiagramGenerator(inv)
        assert gen.inventory is inv
        assert gen.services == {}
        assert gen.relationships == []

    def test_init_with_services(self):
        inv = self._make_inventory(services={
            "ec2_instances": [{"id": "i-1", "name": "test"}],
        })
        gen = DiagramGenerator(inv)
        assert len(gen.services["ec2_instances"]) == 1

    def test_truncate_short_string(self):
        gen = DiagramGenerator(self._make_inventory())
        assert gen._truncate("short", 25) == "short"

    def test_truncate_long_string(self):
        gen = DiagramGenerator(self._make_inventory())
        result = gen._truncate("a" * 30, 25)
        assert len(result) == 25
        assert result.endswith("...")

    def test_truncate_exact_length(self):
        gen = DiagramGenerator(self._make_inventory())
        text = "a" * 25
        assert gen._truncate(text, 25) == text

    def test_service_node_map_completeness(self):
        """Every service type in CATEGORY_MAP should have a node class."""
        for category, service_types in CATEGORY_MAP.items():
            for st in service_types:
                assert st in SERVICE_NODE_MAP, f"{st} in CATEGORY_MAP/{category} but not in SERVICE_NODE_MAP"

    def test_relationship_colors_exist(self):
        """All relationship colors should be valid hex."""
        for rel_type, color in RELATIONSHIP_COLORS.items():
            assert color.startswith("#"), f"{rel_type} has invalid color: {color}"
            assert len(color) == 7, f"{rel_type} color not 7 chars: {color}"

    @patch("cartographer.diagram.Diagram")
    def test_generate_creates_diagram(self, mock_diagram_cls):
        """Test that generate() calls Diagram with correct params."""
        mock_ctx = MagicMock()
        mock_diagram_cls.return_value.__enter__ = MagicMock(return_value=mock_ctx)
        mock_diagram_cls.return_value.__exit__ = MagicMock(return_value=False)

        inv = self._make_inventory()
        gen = DiagramGenerator(inv)
        gen.generate("/tmp/test_arch")

        mock_diagram_cls.assert_called_once()
        call_kwargs = mock_diagram_cls.call_args
        assert "123456789012" in call_kwargs[0][0]
        assert call_kwargs[1]["show"] is False

    @patch("cartographer.diagram.Diagram")
    @patch("cartographer.diagram.Cluster")
    @patch.dict("cartographer.diagram.SERVICE_NODE_MAP", {"ec2_instances": MagicMock()})
    def test_generate_with_resources(self, mock_cluster, mock_diagram_cls):
        mock_ctx = MagicMock()
        mock_diagram_cls.return_value.__enter__ = MagicMock(return_value=mock_ctx)
        mock_diagram_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_cluster.return_value.__enter__ = MagicMock()
        mock_cluster.return_value.__exit__ = MagicMock(return_value=False)

        inv = self._make_inventory(services={
            "ec2_instances": [
                {"id": "i-1", "name": "web-1", "arn": None},
                {"id": "i-2", "name": "web-2", "arn": None},
            ],
        })
        gen = DiagramGenerator(inv)
        gen.generate("/tmp/test_arch")

        # Cluster should be called for "Compute" category
        cluster_names = [call[0][0] for call in mock_cluster.call_args_list]
        assert "Compute" in cluster_names

    @patch("cartographer.diagram.Diagram")
    @patch("cartographer.diagram.Cluster")
    @patch.dict("cartographer.diagram.SERVICE_NODE_MAP", {"ec2_instances": MagicMock()})
    def test_generate_groups_large_resource_sets(self, mock_cluster, mock_diagram_cls):
        mock_ctx = MagicMock()
        mock_diagram_cls.return_value.__enter__ = MagicMock(return_value=mock_ctx)
        mock_diagram_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_cluster.return_value.__enter__ = MagicMock()
        mock_cluster.return_value.__exit__ = MagicMock(return_value=False)

        # More than 8 resources should be grouped
        inv = self._make_inventory(services={
            "ec2_instances": [
                {"id": f"i-{i}", "name": f"inst-{i}", "arn": None}
                for i in range(10)
            ],
        })
        gen = DiagramGenerator(inv)
        gen.generate("/tmp/test_arch")

        # Should have been called without error
        mock_diagram_cls.assert_called_once()

    @patch("cartographer.diagram.Diagram")
    def test_generate_empty_inventory(self, mock_diagram_cls):
        mock_ctx = MagicMock()
        mock_diagram_cls.return_value.__enter__ = MagicMock(return_value=mock_ctx)
        mock_diagram_cls.return_value.__exit__ = MagicMock(return_value=False)

        inv = self._make_inventory()
        gen = DiagramGenerator(inv)
        gen.generate("/tmp/test_empty")

        mock_diagram_cls.assert_called_once()
