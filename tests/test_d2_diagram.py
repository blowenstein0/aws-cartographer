"""Tests for cartographer.d2_diagram.AgenticDiagramGenerator."""

import subprocess
from unittest.mock import MagicMock, mock_open, patch, ANY

import pytest

from cartographer.d2_diagram import AgenticDiagramGenerator


@pytest.fixture
def inventory():
    return {
        "account_id": "123456789012",
        "regions_scanned": ["us-east-1"],
        "services": {"ec2_instances": [{"id": "i-abc"}]},
    }


@pytest.fixture
def generator(inventory):
    with patch("cartographer.d2_diagram.BedrockAgent"), \
         patch("cartographer.d2_diagram.PlannerAgent"), \
         patch("cartographer.d2_diagram.GeneratorAgent"), \
         patch("cartographer.d2_diagram.JudgeAgent"):
        return AgenticDiagramGenerator(inventory)


# --- _svg_to_png tests ---

class TestSvgToPng:
    def test_rsvg_convert_available(self, generator):
        """rsvg-convert succeeds, returns PNG bytes."""
        mock_result = MagicMock(returncode=0)
        fake_png = b"\x89PNG_DATA"
        with patch("cartographer.d2_diagram.subprocess.run", return_value=mock_result) as mock_run, \
             patch("builtins.open", mock_open(read_data=fake_png)), \
             patch("cartographer.d2_diagram.os.unlink"):
            result = generator._svg_to_png("/tmp/test.svg")
        assert result == fake_png
        cmd = mock_run.call_args[0][0]
        assert cmd[0] == "rsvg-convert"
        assert "--width" in cmd
        assert "4000" in cmd

    def test_fallback_to_cairosvg(self, generator):
        """rsvg-convert fails, falls back to cairosvg."""
        fake_png = b"\x89PNG_CAIRO"
        mock_cairosvg = MagicMock()
        mock_cairosvg.svg2png.return_value = fake_png

        with patch("cartographer.d2_diagram.subprocess.run", side_effect=FileNotFoundError), \
             patch.dict("sys.modules", {"cairosvg": mock_cairosvg}):
            result = generator._svg_to_png("/tmp/test.svg")
        assert result == fake_png
        mock_cairosvg.svg2png.assert_called_once_with(url="/tmp/test.svg", output_width=4000)

    def test_returns_none_when_nothing_available(self, generator):
        """Both rsvg-convert and cairosvg unavailable, returns None."""
        with patch("cartographer.d2_diagram.subprocess.run", side_effect=FileNotFoundError), \
             patch.dict("sys.modules", {"cairosvg": None}):
            result = generator._svg_to_png("/tmp/test.svg")
        assert result is None

    def test_max_pixels_zero_no_width_flag(self, generator):
        """max_pixels=0 should not pass --width flag."""
        mock_result = MagicMock(returncode=0)
        fake_png = b"\x89PNG"
        with patch("cartographer.d2_diagram.subprocess.run", return_value=mock_result) as mock_run, \
             patch("builtins.open", mock_open(read_data=fake_png)), \
             patch("cartographer.d2_diagram.os.unlink"):
            result = generator._svg_to_png("/tmp/test.svg", max_pixels=0)
        cmd = mock_run.call_args[0][0]
        assert "--width" not in cmd
        assert result == fake_png


# --- _render_d2 tests ---

class TestRenderD2:
    def test_success(self, generator):
        """Successful render returns True with dagre layout."""
        mock_result = MagicMock(returncode=0)
        with patch("cartographer.d2_diagram.subprocess.run", return_value=mock_result) as mock_run:
            assert generator._render_d2("/usr/bin/d2", "/tmp/test.d2", "/tmp/test.svg") is True
        cmd = mock_run.call_args[0][0]
        assert "--layout" in cmd
        assert "dagre" in cmd

    def test_failure_returns_false(self, generator):
        """Non-zero return code returns False."""
        mock_result = MagicMock(returncode=1, stderr="syntax error")
        with patch("cartographer.d2_diagram.subprocess.run", return_value=mock_result):
            assert generator._render_d2("/usr/bin/d2", "/tmp/t.d2", "/tmp/t.svg") is False

    def test_timeout_returns_false(self, generator):
        """Timeout returns False."""
        with patch("cartographer.d2_diagram.subprocess.run", side_effect=subprocess.TimeoutExpired("d2", 60)):
            assert generator._render_d2("/usr/bin/d2", "/tmp/t.d2", "/tmp/t.svg") is False


# --- generate tests ---

class TestGenerate:
    def test_full_pipeline_pass_first_try(self, generator, tmp_path):
        """Plan -> generate -> judge passes on iteration 1."""
        output = str(tmp_path / "arch")
        generator.planner.plan.return_value = {"tiers": ["t1"], "edges": ["e1"]}
        generator.generator.generate.return_value = "x -> y"
        generator.judge.judge.return_value = {"score": 9, "pass": True, "strengths": "good"}

        with patch("shutil.which", return_value="/usr/bin/d2"), \
             patch.object(generator, "_render_d2", return_value=True), \
             patch.object(generator, "_svg_to_png", return_value=b"\x89PNG"), \
             patch("builtins.open", mock_open(read_data=b"<svg/>")), \
             patch("shutil.copy2"):
            generator.generate(output)

        generator.planner.plan.assert_called_once()
        generator.generator.generate.assert_called_once()
        generator.judge.judge.assert_called_once()

    def test_judge_failure_triggers_revision(self, generator, tmp_path):
        """Judge fails first iteration, triggers a second generation."""
        output = str(tmp_path / "arch")
        generator.planner.plan.return_value = {"tiers": [], "edges": []}
        generator.generator.generate.side_effect = ["code_v1", "code_v2"]
        generator.judge.judge.side_effect = [
            {"score": 4, "pass": False, "feedback": "fix layout"},
            {"score": 9, "pass": True},
        ]

        with patch("shutil.which", return_value="/usr/bin/d2"), \
             patch.object(generator, "_render_d2", return_value=True), \
             patch.object(generator, "_svg_to_png", return_value=b"\x89PNG"), \
             patch("builtins.open", mock_open(read_data=b"<svg/>")), \
             patch("shutil.copy2"):
            generator.generate(output)

        assert generator.generator.generate.call_count == 2
        assert generator.judge.judge.call_count == 2

    def test_max_iterations_uses_best(self, generator, tmp_path):
        """When max iterations reached, uses best scoring result."""
        generator.max_iterations = 2
        output = str(tmp_path / "arch")
        generator.planner.plan.return_value = {"tiers": [], "edges": []}
        generator.generator.generate.side_effect = ["code_v1", "code_v2"]
        generator.judge.judge.side_effect = [
            {"score": 6, "pass": False, "feedback": "needs work"},
            {"score": 5, "pass": False, "feedback": "worse"},
        ]

        with patch("shutil.which", return_value="/usr/bin/d2"), \
             patch.object(generator, "_render_d2", return_value=True) as mock_render, \
             patch.object(generator, "_svg_to_png", return_value=b"\x89PNG"), \
             patch("builtins.open", mock_open(read_data=b"<svg/>")), \
             patch("shutil.copy2"):
            generator.generate(output)

        # Best was code_v1 (score 6), so _render_d2 is called a 3rd time to re-render best
        assert mock_render.call_count == 3

    def test_raises_if_d2_not_found(self, generator, tmp_path):
        """RuntimeError raised when d2 binary not found."""
        with patch("shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="D2 CLI not found"):
                generator.generate(str(tmp_path / "arch"))
