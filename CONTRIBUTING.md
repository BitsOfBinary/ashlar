# Contributing to Ashlar

Thanks for your interest in contributing! Bug reports, documentation improvements, test coverage, CLI/workbench fixes, and SAT skill refinements are all welcome.

For schema changes, new SAT artifact types, or larger workflow changes, please open an issue first so we can align on design before you invest time in a pull request.

## Local Development Setup

Ashlar requires **Python 3.10+**. The core CLI (`scripts/cti_assess.py`) and local web workbench (`scripts/ashlar_web.py`) must remain pure Python standard library with zero required runtime dependencies.

Clone the repository and optionally install full schema validation and dev tools:

```sh
python -m pip install -e ".[full,dev]"
```

*(Use `python3` instead of `python` on macOS/Linux if needed.)*

## Verification Before Opening a PR

Run the full check suite locally before submitting changes:

```sh
python -m unittest discover -s tests -q
ruff check scripts tests
mypy scripts tests
python scripts/cti_assess.py validate --strict examples
python scripts/cti_assess.py validate --strict tests/fixtures
python scripts/cti_assess.py validate --strict templates
```

If you intentionally modify any example assessment JSON under `examples/`, rebuild the L0 index so CI stays in sync:

```sh
python scripts/cti_assess.py index --dir examples
```

CI runs both full-dependency checks and stdlib-only test jobs (Ubuntu Python 3.10 and Windows Python 3.12), plus a non-editable wheel install smoke test for the `cti-assess` console entrypoint.

## Repository Invariants

- **Keep layers aligned:** When changing assessment behavior, CLI flags, or schema fields, keep `schema/assessment.schema.json`, `scripts/cti_assess.py`, `scripts/ashlar_web.py`, `docs/`, and `.agents/skills/` in sync.
- **Keep skills portable:** All `.agents/skills/*/SKILL.md` files use open frontmatter with `name` and `description` only.
- **Keep working CTI out of Git:** Store personal or internal assessments in the gitignored `assessments/` directory. Do not commit TLP-restricted material or modify `examples/` and `tests/fixtures/` unless intentionally updating the reference suites and their tests.
- **Avoid em-dashes:** Prefer hyphens (`-`), colons, or parentheses in prose (en-dashes `–` are fine for numeric ranges such as `2025–2026` or `Tier 1–3`).

## License

By contributing to Ashlar, you agree that your contributions will be licensed under the [MIT No Attribution (MIT-0)](LICENSE) license.
