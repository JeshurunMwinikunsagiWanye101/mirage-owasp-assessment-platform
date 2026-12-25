# Contributing

1. Branch from `main`; add tests for new behaviour.
2. Run `python -m pytest -q` and `ruff check src tests scripts samples`.
3. Run `python scripts/run_demo.py`; commit only genuine generated evidence.
4. Never add scanning of third-party systems, real credentials, or real client data. Authorised local/synthetic targets only.
