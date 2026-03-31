# AWS Cartographer

## Architecture
- **cartographer/** — Python package: CLI entry point, service scanners, diagram generator, report writer
- **infra/** — CDK stack: optional Lambda-based scheduled scanning with S3 storage
- **tests/** — pytest tests using moto for AWS mocking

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
