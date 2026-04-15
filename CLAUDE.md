# AWS Cartographer

## Architecture
- **Runtime:** Python 3.9+
- **Deployment:** CLI tool (local) or optional AWS Lambda via CDK (7-day schedule)
- **Infra:** S3 (scan outputs), Lambda (scheduled scanning), IAM/STS (cross-account role assumption)
- **cartographer/** — CLI entry point, service scanners, diagram generator, report writer
- **infra/** — CDK stack for Lambda-based scheduled scanning
- **tests/** — pytest with moto for AWS mocking

## Key Details
- Single entry point: `cartographer scan --role-arn <ARN>`
- Assumes IAM role via STS, then scans all supported services
- Generates: architecture.png (diagram), report.md (documentation), inventory.json (raw data)
- Uses `diagrams` library (requires graphviz) for architecture visualization
- Uses `rich` for CLI output formatting
- Uses `click` for CLI argument parsing

## Development
- Install: `pip install -e ".[dev]"`
- Tests: `pytest`

## Conventions
- Never ask for confirmation before actions (only pause for destructive operations)
- Commit and push without asking
- Keep responses short and direct
