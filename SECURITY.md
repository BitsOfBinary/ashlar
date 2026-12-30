# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, submit a private report via GitHub Private Vulnerability Reporting / Security Advisories:

- https://github.com/BitsOfBinary/ashlar/security/advisories/new

When reporting, please include:

- A brief description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions or a minimal proof of concept.
- The affected command, module, or endpoint (for example: `serve`, `export-html`, `scripts/cti_assess.py`, or `schema/assessment.schema.json`).
- Any relevant environment details (OS, Python version, whether optional `jsonschema` is installed).

This is an open-source project maintained on a best-effort basis. We aim to acknowledge reports promptly, validate the issue, and coordinate a fix before public disclosure.

## Security Model & Trust Boundaries

### In Scope

- **Local web workbench (`scripts/ashlar_web.py`):** loopback-only binding, `Host` / `Origin` / `Sec-Fetch-Site` checks, CSRF token enforcement (`X-Ashlar-Token`), Content Security Policy headers, path traversal or write confinement outside the active workspace, protection of reference suites (`examples/`, `tests/fixtures/`), and XSS in `serve` or `export-html`.
- **CLI & schema tooling (`scripts/cti_assess.py`):** unsafe path handling, snapshot hash verification (`content_hash`), unintended disclosure of hidden AI conclusions/scores in `--blind` or `--neutral` views, and `dissemination_clearance` vs. `evidence[].tlp` non-downgrade enforcement in `validate`.

### Known Boundaries (Out of Scope)

- **Single-user localhost server:** `cti_assess.py serve` is intended solely for local single-user loopback (`127.0.0.1`) use. It is not designed for multi-user authentication or direct network exposure.
- **Prompt injection in untrusted sources:** Content inside vendor blogs, forum posts, `inputs/`, `_hydrated_snapshot`, and `_hydrated_workpaper` may be attacker-controlled. Ashlar flags hydrated L2 payloads as untrusted data, but execution sandboxing, tool permissions, and network egress controls are the responsibility of your AI client.
- **Prompt-guided OPSEC & TLP boundaries:** Handling guidance in `templates/requirements.md` and `AGENTS.md` is read by the AI model rather than enforced as a network firewall. Processing `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`, or sensitive internal telemetry requires an approved/local model setup and environment-level controls.
- **Local audit hash chain:** Chained `audit_hash` values in `reviews[]` detect accidental local edits and drift, not a malicious actor with arbitrary write access to local assessment files.
