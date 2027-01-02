# Ashlar Schema and Opt-In Modules

Canonical data model specification (schema version `0.1.0`), backed by [schema/assessment.schema.json](../schema/assessment.schema.json) (JSON Schema Draft 2020-12).

---

## 1. Canonical Format Rule (Zero Duplication)

- **Canonical records:** Compact, single-source `.json` files.
- **Authoring templates:** Copy-and-fill `.json` templates (`tier1-triage-signal.json`, `tier2-assessment.json`, `tier3-high-stakes-ach.json`) live in [templates/](../templates/) alongside [templates/README.md](../templates/README.md) and the optional [requirements.md](../templates/requirements.md) workspace context file (the definitive contract is always [schema/assessment.schema.json](../schema/assessment.schema.json)). To scaffold a new starter record from the CLI, run `python scripts/cti_assess.py init --tier 1|2|3 --out assessments/<slug>.json [--human]`. All CLI commands operate exclusively on `.json` files.
- **Human audit views:** Generated on demand via `cti_assess.py render <file>`, `render <file> --consumer` (short stakeholder brief with the bottom line up front), `render <file> --blind` (strict blind default; `--strict-blind` alias), or `render <file> --light-blind` (rapid triage). See [docs/methodology.md §4](methodology.md#4-transparent-review--optional-anti-anchoring-blind-mode) for the canonical field visibility matrix.
- **Audit hash on reviews:** `reviews[].audit_hash` is optional in the schema so hand-authored records stay valid without manual hashing. All CLI-created review, supersede, and blast-radius flag entries append a chained `audit_hash`, and `cti_assess.py eval` flags reviews missing `audit_hash`.
- **Cold sidecars (`L2`):** Heavy ACH matrices (>8 rows) offload to `workpapers/<id>.ach.json`; local raw source snapshots live in `snapshots/` with normalised SHA-256 verification.

---

## 2. Core Fields

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | `enum "0.1.0"` | Yes | Current schema version (`"0.1.0"`). |
| `assessment_id` | `string` | Yes | Stable ID (e.g., `ASM-2026-002`). Version-specific anchors use `ASM-ID@vN#A#` (unversioned `ASM-ID#A#` resolves to the highest active non-`superseded` version). |
| `version` | `integer >= 1` | Yes | Monotonic version; increment with `supersedes` link on material updates. |
| `status` | `enum` | Yes | `ai-candidate`, `collection-gap`, `in-review`, `endorsed`, `amended`, `needs-review`, `rejected`, `deferred`, `human-authored`, `superseded`, `retracted`. |
| `tier` | `1 \| 2 \| 3` | No | Rigour hint (cross-checked against `decision_context.decision_differential`). |
| `created_at` | `date-time` | Yes | ISO 8601 creation timestamp. |
| `updated_at` | `date-time \| null` | No | ISO 8601 timestamp of the most recent update. |
| `modules_enabled` | `string[]` | Yes | Subset of `source-grading`, `structured-reasoning`, `team-governance`, `interop-stix-prov`. |
| `claim` | `object` | Yes | `type`, optional `title` (`<= 100` chars), `statement` (`<= 280` chars), optional `narrative` (`<= 800` chars, `[E#]` citations), `scope`, `timeframe`, `question`, optional `tested_hypothesis_ids` (`H#` IDs binding scalar PHIA/Brier scoring to a single hypothesis or disjunctive union). |
| `decision_context` | `object` | No | Flexible `consumers[]`, optional `requirement_ids[]` (propagated to `index.jsonl` when populated for `query --requirement`), `decision_at_stake`, `decision_differential` (`high\|moderate\|low\|none`), `if_leading_holds`, `if_alternative_holds`, optional `interim_posture` (`<= 240`), optional `consumer_outcome` (`<= 300`). |
| `collection_gaps` | `object[]` | If `collection-gap` | `{ id, gap, optional recommended_pivot, resolves[], priority }` (`recommended_pivot` only when tools are configured; `resolves[]` accepts `H#`, `SC#`, `A#`, `E#`, `S#` signpost IDs, `T#` chronology event IDs, `cluster-diamond` relationship labels, or `artifact_id`). |
| `evidence` | `object[]` | Yes | **Hypothesis-neutral** (no `role`): `id`, multi-platform URI `source_ref`, `summary` (`<= 280`), optional `source_group`, optional `tlp` (`TLP:CLEAR\|TLP:GREEN\|TLP:AMBER\|TLP:AMBER+STRICT\|TLP:RED`), optional `observation_kind` (incl. `enrichment`), optional `evidence_nature` (`observable\|assertion`), optional `first_party` (`boolean`), `excerpt` (`<= 300`), `snapshot_ref`, `content_hash`, `captured_at`, `workpaper_ref`, `verified_by_human`, `source_grading`. |
| `judgment` | `object` | Yes | `ai_judgment`, `effective_judgment` (`set_by`), optional `ai_signal`, optional `calibration` (`outcome`: `confirmed\|falsified\|prevented-by-action\|indeterminate\|null`, `resolved_at`, `resolved_by`, `resolution_note`). |
| `provenance` | `object` | Yes | `author_type`, `agent_id`, `model`, `reasoning_effort` (`none\|low\|medium\|high\|max\|null`), `model_source` (`runtime\|user-declared\|self-reported\|null`), `execution_mode` (`isolated-subagents\|single-context\|api-pipeline\|human-only\|null`), `prompt_or_workflow_ref` (Ashlar or upstream collection/enrichment workflow), `prompt_template_hash`, `skill_chain[]` (Ashlar's canonical SAT names listed in §3 only), `routing_rationale` (`<= 500`), `input_refs[]` (incl. raw upstream dossiers/snapshots), optional `formal_workpaper_ref` (relative path to plain-text `workpapers/<id>.epi` verified by `epistemic`; see [docs/formal-verification.md](formal-verification.md)). |
| `sat_artifacts` | `object[]` | No | Composable array of SAT schemas selected by `technique` (see §3). |
| `links` | `object[]` | No | Typed edges: `relationship`, `target_type` (incl. `tip_entity` for OpenCTI/MISP/Synapse), `target_id`, optional `note`. |
| `reviews` | `object[]` | Yes | Append-only human review and sign-off: `review_id`, `reviewer`, `reviewed_at`, `decision`, `rationale`, optional `verification` (required on `endorse`/`amend`, see §4), `changes_made`, `cell_overrides`, `assumption_overrides`, `audit_hash`. |
| `team_governance` | `object` | No | Opt-in governance metadata (`owner`, `required_reviewers`, `dissemination_clearance`, `review_sla`, `review_by`, `blind_audit_sample`, `escalation_trigger`; see §5). |
| `interop` | `object` | No | Opt-in external/STIX/PROV references (`external_refs[]`, `stix_refs[]`, `prov_bundle_uri`; see §5). |

### Multi-Platform URI Conventions (`evidence[].source_ref` & `links[].target_id`)

| Platform / Source | Example URI |
| :--- | :--- |
| External report / OSINT | `https://vendor-a.example/research/rmm-drop-dec2026` |
| STIX 2.1 object | `stix://malware--3a1b8f00-1122-4333-8444-5566778899aa` |
| OpenCTI entity | `opencti://intrusion-set--unc4821-profile` |
| MISP event / attribute | `misp://events/48291` |
| Vertex Synapse node / Storm pivot | `synapse://node/inet:ipv4:198.51.100.44` |
| SIEM / EDR query or case | `siem://case/2026-1204/initial-loader` |
| Local assessment / file | `internal://assessments/ASM-2026-002` or `file://...` |

### Local L2 Snapshots (`evidence[]`)
Capture immutable local artefacts via `cti_assess.py snapshot`, preserving the source file extension (`--out snapshots/<id>.<ext>`, e.g., `.md`, `.txt`, `.json`) or batch-capturing multiple files (`python scripts/cti_assess.py snapshot <files...> --out-dir snapshots/ --relative-to <dir>`):
```json
{
  "id": "E1",
  "source_ref": "stix://malware--3a1b8f00-1122-4333-8444-5566778899aa",
  "observation_kind": "artifact",
  "summary": "Custom loader binary shares 82% code similarity with known UNC4821 samples.",
  "snapshot_ref": "snapshots/ASM-2026-002-E1.json",
  "content_hash": "sha256:72b5bed0fa31522d7692782d4e510a38f851d090a6ccf73b43d62439c8ee0da8",
  "captured_at": "2026-12-20T21:10:00Z"
}
```
Hashes normalise UTF-8 `\r\n` to `\n` for cross-platform validation consistency. When multiple sibling assessments draw from the same source pack (Source Intake / Multi-Question Fan-Out), name snapshots by source rather than assessment ID (e.g., `snapshots/src-2026-12-deutz-blackpoint.md`); `project --level l2` deduplicates shared snapshots, `eval` tracks references directory-wide (zero false orphans), and `blast-radius` matches shared `snapshots/...` paths, `grp:<group>`, and base URLs (including `#fragment` citations).

### External Dossiers, Workpapers, and Enum Mapping

- **Upstream dossiers & raw outputs:** Keep upstream AI narratives and conclusions from external collection/enrichment tools, MCP servers, or skill packs under `inputs/` (referenced in `provenance.input_refs` and `provenance.prompt_or_workflow_ref`, never attached to `evidence[].snapshot_ref` so `--neutral` L2 hydration never leaks conclusions). Snapshot only raw observable/enrichment outputs under `snapshots/` and reference them via `evidence[].snapshot_ref` (SHA-256 verified) and `provenance.input_refs`. Sidecars attached via `workpaper_ref` also load cleanly as either JSON or plain-text/Markdown during `project --level l2`.
- **Provenance separation:** Keep `provenance.skill_chain` strictly to Ashlar's canonical SAT names (listed in §3). Record upstream collection/enrichment workflows in `provenance.prompt_or_workflow_ref` (and optional `interop.external_refs`).
- **Model & execution provenance:** Use canonical provider/model IDs (e.g., `anthropic/claude-opus-4-6`, `google/gemini-2.5-pro`) when known, normalize `reasoning_effort` to `none|low|medium|high|max` (mapping `minimal`→`low` and `xhigh`→`max`), and record capture trust in `model_source` (`runtime` > `user-declared` > `self-reported`) plus isolation posture in `execution_mode` (`isolated-subagents|single-context|api-pipeline|human-only`). Leave fields `null` when unknown; never guess or use generic placeholders like `"subagent"`. `cti_assess.py stamp-provenance` stamps these deterministically from active per-session runtime metadata (`--auto`, paired with `.agents/hooks.json` in Antigravity), `--dir` batch stamping, CLI flags, or per-run `ASHLAR_MODEL`, `ASHLAR_REASONING_EFFORT`, `ASHLAR_MODEL_SOURCE`, `ASHLAR_EXECUTION_MODE`, and `ASHLAR_AGENT_ID` env vars.
- **Mapping external outputs cleanly:**
  - `evidence[].observation_kind`: use **`enrichment`** for third-party API/MCP lookups (reputation, passive DNS, WHOIS, sandbox enrichment). Other kinds cover `telemetry`, `artifact`, `osint-report`, `tip-entity`, `human-reporting`, and `baseline-context` (excluded from `unique_source_count`; use `telemetry` for concrete internal EDR/SIEM query results). `validate` emits a soft warning if `evidence[].captured_at` is later than `updated_at` (or `created_at`).
  - `evidence[].evidence_nature` & `evidence[].first_party`: `observation_kind` captures the source channel, while optional `evidence_nature` (`observable` \| `assertion`) separates technical observables from third-party analytical assertions, and `first_party: true` (or `siem://` `telemetry`/`artifact`) marks authoritative internal sensors.
  - `claim.type`: map IOC/infrastructure verdicts and actor/malware profiles onto the existing enum (`triage-signal`, `activity-status`, `campaign-clustering`, `attribution`, `capability`, `intent`, `exposure`, or `forecast`). Use `activity-status` for operational-status questions (e.g., `"Is APT41 still active?"`).

---

## 3. Composable `sat_artifacts[]`

Each item in `sat_artifacts[]` sets a `technique` field (such as `"ach"` or `"kac"`), which selects the matching schema and validation rules below:

| `technique` | Required Core Fields | Key Validation Rules |
| :--- | :--- | :--- |
| **`quality-of-info`** | `corroboration_gaps[]`, `circularity_flags[]`, `deception_flags[]` | Flags reposted or derivative items (`derived_from`) so ACH zeroes them out |
| **`ach`** | `hypotheses[]` (`>= 2`, `>= 1` Null), `evidence_matrix[]` and/or `workpaper_ref` | `weight` adds `"zero-circular"`; optional `independence_group`; deterministic `sensitivity` (`score_margin`, `runner_up_hypothesis_id`, `close_call`, `pivotal_evidence_refs`, `pivotal_independence_groups`, `single_group_dominant`, `tied_leading_hypothesis_ids`, `tied_runner_up_hypothesis_ids`) |
| **`cluster-diamond`** | `subject_ref`, `relationship_hypothesis`, `vertices{adversary, capability, infrastructure, victim}` | Non-mutually-exclusive clustering (incl. Initial Access Broker `handoff-iab-to-affiliate`); all vertex `evidence_refs` grounded |
| **`chronology`** | `events[]` (`>= 2`, each `{ id, event_time, event, evidence_refs[] }`) | Validates ISO dates, `event_time_end >= event_time`, `reported_at >= event_time`, duplicate IDs, and grounded `evidence_refs`; warns on out-of-order events and `>= 30`-day reporting lag without `lag_note` |
| **`deception-check`** | `subject`, `overall_deception_likelihood`, `mom{motive, opportunity, means}`, `pop`, `moses`, `eve` | All 6 dimension `evidence_refs` grounded; warns when `overall_deception_likelihood: "high"` conflicts with `analytic_confidence: "high"` or lacks `medium`/`high` dimensions, or all-high MOM conflicts with `low` overall |
| **`scenario-foresight`** | `drivers[]`, `scenarios[]` (`>= 2`) | `baseline`, `plausible-alternative`, `wildcard` framings; all `evidence_refs` grounded |
| **`kac`** | `assumptions[]` (`id`, `statement`, `fragility`, `status`, `impact_if_wrong`) | Anchorable via `ASM-ID#A#`; deduplicate via `L0` first |
| **`devils-advocacy`** | `target_hypothesis_id`, `counter_narrative` (`<= 600`), `key_weaknesses[]`, `flip_condition` | Trigger on close calls, contested leads, or on-demand audits |
| **`indicators-signposts`** | `signposts[]` (`id`, `observable`, `direction`, optional `target_hypothesis_id`, `query_or_monitor_ref`, `status`, `owner`, `action_if_triggered`), optional `workpaper_ref` | `status` (`planned\|watching\|triggered\|expired`); `target_hypothesis_id` accepts `H#`, `SC#`, `A#`, `cluster-diamond` relationship labels, or `artifact_id`; populate `query_or_monitor_ref` only when monitoring platforms/feeds are configured |

---

## 4. Documented Review Verification (`reviews[].verification`)

Required for `decision: "endorse"` and `"amend"` (exempt for automated `"flag-needs-review"`):
```json
"verification": {
  "verified_evidence_refs": ["E1", "E4", "E5"],
  "reviewed_assumption_ids": ["A1"],
  "alternative_considered": "Weighed H3 (leaked loader + commodity RMM broker) given zero C2 overlap.",
  "unanchored_review": true,
  "blind_mode": "strict"
}
```
`reviews[].decision` also accepts `"claim-review"` (appended by `start-review --reviewer`). `alternative_considered` is optional across all verification profiles (`10-300` chars when supplied; emits a soft warning if omitted on `strict` records). `cti_assess.py validate` verifies that every referenced evidence/assumption ID exists (`review --verified-evidence` accepts `all`, and `--reviewed-assumptions` accepts `high`, `all`, or linked upstream `ASM-ID#A#` assumption anchors listed in `links[]` in addition to local `A#` IDs), and enforces every local `high`-fragility KAC assumption ID on `endorse` as a hard error in `strict` mode (Tier 3, `decision_differential: "high"`, `required_reviewers > 1`, or `external-tlp-*`) and a warning in `lightweight`/`standard` modes.

---

## 5. Opt-In Modules 3 & 4 (`team-governance` & `interop-stix-prov`)

> **Implementation status (optional / exploratory hooks):** Modules 3 & 4 (`team_governance` and `interop`/STIX export) are **optional / exploratory hooks** that demonstrate schema extensibility beyond Ashlar's core local-first solo/small-team workflow, not a multi-user governance server. Both are validated by schema and `cti_assess.py validate`: `dissemination_clearance`, `owner`, `review_sla`, `review_by`, and `escalation_trigger` are rendered and propagated to `index.jsonl`; `required_reviewers` (multi-reviewer sign-off) and strict `external-tlp-*` URI/status hygiene errors are enforced by `validate`/`review`; and a deterministic stdlib STIX 2.1 bundle exporter is available via `cti_assess.py export-stix`. Note that chained `audit_hash` values in local flat files provide **accidental-edit integrity**, not multi-user cryptographic tamper-proofing. For a zero-server multi-reviewer pattern using Git branches, `--if-updated-at`, and CI `validate` gates, see the [Small-Team Git-PR Workflow](methodology.md#small-team-git-pr-workflow-zero-server-multi-reviewer-pattern).

- **`team_governance`**: `owner`, `required_reviewers`, `dissemination_clearance` (`internal-draft` | `team-internal` | `org-wide` | `external-tlp-amber` | `external-tlp-amber-strict` | `external-tlp-green` | `external-tlp-clear` | `tlp-red`), `review_sla`, `review_by`, `blind_audit_sample`, `escalation_trigger`. `cti_assess.py validate` enforces a TLP non-downgrade ceiling: an external/TLP `dissemination_clearance` cannot be less restrictive than any cited `evidence[].tlp` (and `org-wide` paired with `TLP:RED` emits a warning).
- **`interop`**: `external_refs[]`, `stix_refs[]` (validated against STIX 2.1 `<type>--<uuid>` pattern), `prov_bundle_uri`.
  - **W3C PROV:** `evidence[]`, snapshots & assessments → `prov:Entity`; router/review execution → `prov:Activity`; `provenance.agent_id` & `reviews[].reviewer` → `prov:Agent`.
  - **STIX 2.1:** Assessment → `report` (`extension-definition` property extension storing `claim_statement`, `ai_judgment`, `effective_judgment`, `ai_signal`, `decision_context`, `sat_artifacts`, `collection_gaps`, `prompt_template_hash`, `dissemination_clearance`, `team_governance`, and `provenance`); `dissemination_clearance` → TLP 2.0 `object_marking_refs` + `marking-definition`; `interop.external_refs[]` → `external_references`; non-self `object_refs` (deterministic summary `note` fallback when no STIX/assessment refs exist); `reviews[]` → `opinion`; `links[]` → `relationship`.
  - **STIX `stix://` URI convention:** `links[].target_id` with `target_type: "stix_object"` accepts `stix://<stix-id>` or bare `<stix-id>`; `interop.stix_refs[]` uses bare STIX 2.1 IDs (`<type>--<uuid>`).
  - **Draft PHIA → STIX 2.1 `confidence` mapping:** `remote-chance`→`5`, `highly-unlikely`→`15`, `unlikely`→`30`, `realistic-possibility`→`45`, `likely`→`65`, `highly-likely`→`85`, `almost-certain`→`95` (note: separate `analytic_confidence` should be retained in the extension so likelihood and confidence are never collapsed).
  - **Draft `reviews[].decision` → STIX 2.1 `opinion` mapping:** `endorse`→`strongly-agree`/`agree`, `amend`→`neutral`/`disagree`, `reject`→`strongly-disagree`, `retract`→`strongly-disagree`.
