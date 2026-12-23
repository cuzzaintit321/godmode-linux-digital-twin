# Contributing to GODMODE

Thank you for contributing to `godmode-linux-digital-twin`.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Quality & Security Checks

Run all checks locally before opening a pull request:

```bash
ruff check .
ruff format --check .
bandit -r server agent -ll
pip-audit -r requirements.txt
pytest -v
```

### Container Verification

To verify the Docker image and Compose hardening locally using a disposable configuration:

```bash
cp .env.example .env
python3 - <<'PY'
import pathlib, secrets
p = pathlib.Path(".env")
p.write_text(p.read_text().replace("REPLACE_WITH_RANDOM_TOKEN", secrets.token_urlsafe(32)))
PY
docker compose config --quiet
docker compose build
```

Remember to remove `.env` and clean up temporary containers when finished (`docker compose down -v`).

## Coding Standards

- Follow the formatting and lint rules configured in [pyproject.toml](pyproject.toml) (`ruff`, line length 100).
- Preserve the read-only telemetry contract: never add remote command execution or unauthenticated network access.
- Do not bypass security checks (`#nosec`, disabling tests, or weakening CSP/auth defaults).
- Add unit or integration regression tests under [tests/](tests/) for every bug fix, endpoint change, or hardening rule.
- Do not commit secrets, `.env` files, or SQLite database files under `data/`.
