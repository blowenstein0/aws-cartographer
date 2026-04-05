"""Tests for cartographer.cli CLI commands."""

from click.testing import CliRunner

from cartographer.cli import main


runner = CliRunner()


class TestScan:
    def test_requires_role_arn_or_current_credentials(self):
        result = runner.invoke(main, ["scan"])
        assert result.exit_code != 0
        assert "Either --role-arn or --use-current-credentials" in result.output

    def test_help_shows_all_options(self):
        result = runner.invoke(main, ["scan", "--help"])
        assert result.exit_code == 0
        for flag in ["--role-arn", "--use-current-credentials", "--region",
                      "--output", "--json-only", "--agentic", "--bedrock-region",
                      "--bedrock-model", "--audit", "--session-name", "--external-id"]:
            assert flag in result.output


class TestDiff:
    def test_command_exists(self):
        result = runner.invoke(main, ["diff", "--help"])
        assert result.exit_code == 0
        assert "--baseline" in result.output


class TestAudit:
    def test_command_exists(self):
        result = runner.invoke(main, ["audit", "--help"])
        assert result.exit_code == 0
        assert "--inventory" in result.output
