# Contributing

Thanks for helping improve `inyector`. Contributions should make authorized security testing safer, clearer, and more reliable.

## Before opening an issue or pull request

- Check existing issues and pull requests first.
- Include the version, operating system, Docker version, and a minimal reproduction using the repository's local integration labs.
- Remove tokens, cookies, credentials, personal information, and real target details from logs and screenshots.
- For a suspected security issue, follow [SECURITY.md](SECURITY.md) instead of filing a public issue.

## Safe contribution scope

Good contributions include documentation, accessibility, portability, test reliability, safe defaults, accurate reporting, dependency maintenance, and tests against the local fixtures under `tests/integration/`.

Do not submit changes intended to facilitate unauthorized access, stealth against real services, evasion of protective controls, credential or data extraction, or scanning of third-party targets. New tests must use local fixtures or systems for which the contributor has explicit authorization. Do not include live targets, real credentials, or personal data in fixtures.

## Development and tests

The project targets Python 3.11 and uses Docker for integration tests. Run the existing checks before submitting changes:

```bash
pip install -r requirements-dev.txt
ruff check inyector/ tests/
mypy inyector/
pytest tests/ --ignore=tests/integration -v
```

Integration tests create local lab containers and should be run only in an environment where Docker is available:

```bash
docker compose build
pytest tests/integration/ -v
```

Keep pull requests focused, explain the user impact, and update `CHANGELOG.md` for notable changes using its existing format.
