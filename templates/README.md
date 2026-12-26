# Assessment Templates

Copy-and-fill `.json` templates for Ashlar assessments, plus the optional workspace context file [requirements.md](requirements.md).

In normal use, the `cti-assess` AI agent generates assessments for you and analysts review them (via `render --blind` and `review`). These tier templates are primarily reference shapes for custom scripts/pipelines emitting Ashlar JSON or occasional manual records.

- **Single format rule:** All Ashlar CLI commands operate exclusively on canonical `.json` files.
- **CLI scaffolding:** Generate a new starter record from these templates via `python scripts/cti_assess.py init --tier 1|2|3 --out assessments/<slug>.json [--human]`.
- **Schema reference:** See [docs/schema.md](../docs/schema.md) and [schema/assessment.schema.json](../schema/assessment.schema.json) for allowed enums, character limits, and optional modules (`team-governance`, `interop-stix-prov`).

---

## Files in This Folder

| File | Tier | Typical Review Time | `decision_differential` | Included Modules & SATs |
| :--- | :---: | :--- | :--- | :--- |
| [tier1-triage-signal.json](tier1-triage-signal.json) | `1` | `<2 min` | `low` / `none` | Compact signal (`modules_enabled: []`, no `sat_artifacts`). |
| [tier2-assessment.json](tier2-assessment.json) | `2` | `5-15 min` | `moderate` | `source-grading`, `structured-reasoning` (`quality-of-info`, `kac`, `indicators-signposts`). |
| [tier3-high-stakes-ach.json](tier3-high-stakes-ach.json) | `3` | `20-60 min` | `high` | Admiralty grading + `quality-of-info`, `ach`, `kac`, `devils-advocacy`, `indicators-signposts`. Swap `ach` for `scenario-foresight` (forecasts) or `cluster-diamond` (clustering) when the question structure fits better. |
| [requirements.md](requirements.md) | N/A | Edit once | N/A | Optional workspace requirements (consumers, scope, opt-in tool URIs, PIR/governance defaults) read by the `cti-assess` agent. |

---

## Hand-Authoring as a Human

The starter `.json` files default to `status: "ai-candidate"` (an unreviewed AI draft). Pass `--human` to `python scripts/cti_assess.py init --tier 1|2|3 --out assessments/<slug>.json --human` to pre-fill these fields automatically, or update them manually:

| Field | Value for Human-Authored Record |
| :--- | :--- |
| `status` | `"human-authored"` |
| `provenance.author_type` | `"human"` |
| `judgment.ai_judgment` | `null` |
| `judgment.effective_judgment.set_by` | `"human-authored"` |
