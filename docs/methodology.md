# Ashlar Methodology and Lifecycle

This document defines *how* human analysts review, govern, and calibrate Ashlar assessments whose depth matches the **security or business decision they inform** (such as updating detections, guiding incident response, or briefing leadership), while staying resistant to anchoring bias and auditable over time.

> **Audience & scope:** Use this guide for **human review, lifecycle governance, calibration, and UK PHIA rating scales**. For the **agentic 4-phase drafting pipeline, SAT routing, proactive corroboration, `L0`/`L1`/`L2` context budgets, and deterministic ACH maths**, see [docs/ai-execution.md](ai-execution.md).

---

## 1. Core Principles

1. **Match the analytical method to the question, not a fixed checklist.** Choose techniques based on the structure of the question (whether options are mutually exclusive, overlapping, or forward-looking) and how much the answer matters (`decision_context.decision_differential`). Do not force Analysis of Competing Hypotheses (ACH) onto overlapping threat activity (such as an access broker handing off to a ransomware group) or forward-looking forecasts, and skip heavy techniques when different answers would lead to the same operational action.
2. **Keep evidence neutral and stop when key evidence is missing.** Phase 1 collects neutral facts (`observation_kind`, platform URIs, optional local snapshots) without tagging items as "supporting" or "contradicting" a conclusion upfront. If Phase 2 finds that the available evidence cannot separate the competing explanations, stop at `status: "collection-gap"` and list what is missing (along with suggested follow-up queries when tools are configured) instead of forcing a guess.
3. **AI drafts the analysis; humans review and sign off.** AI fills in `judgment.ai_judgment` while keeping raw model scores separate in `judgment.ai_signal`. Only human `reviews[]` entries with documented verification can move an assessment to `endorsed` or `amended`.
4. **Preserve AI-vs-human differences and version history.** Never overwrite `ai_judgment` or `ai_reasoning`. Routine reviews are logged in `reviews[]`; major updates driven by new intelligence create a new `version` linked through `supersedes`.
5. **Transparent learning first; targeted blind review when stakes demand it.** This is an explicit **throughput vs. independence tradeoff**: transparent review optimizes speed and learning (at the cost of initial anchoring), whereas strict blind review protects independent judgment (at higher cognitive effort). Ashlar presents clear, source-cited reasoning by default and lets teams opt into `--blind` (or guided blind review in `serve`) on high-stakes, contested, or sampled reviews, matching the mode to the stakes instead of pretending you get both for free.
6. **Track both review patterns and forecast accuracy.** Pair immediate **review and override tracking** (`process_audit`) with long-term **forecast accuracy scoring** (`outcome_brier`), keeping `prevented-by-action` and `indeterminate` outcomes out of the accuracy score so they do not skew results.

---

## 2. Assessment Lifecycle & State Machine

Every assessment JSON has a `status` field tracking where it sits in its lifecycle. The diagram below shows how a record moves from initial creation through review, active use, and retirement, and `cti_assess.py validate` checks the rules for whichever `status` a file holds.

```mermaid
flowchart TD
    subgraph S1 ["1. Starting States - New Record"]
        CG["collection-gap<br>Evidence cannot decide yet"]
        AIC["ai-candidate<br>AI draft ready for review"]
        HA["human-authored<br>Written directly by an analyst"]
    end

    subgraph S2 ["2. Review & Parking"]
        IR["in-review<br>Claimed via start-review<br>(or awaiting multi-reviewer sign-off)"]
        DEF["deferred<br>Parked for later"]
        NR["needs-review<br>Flagged after upstream change"]
    end

    subgraph S3 ["3. Approved / Active"]
        APP["endorsed / amended<br>Human-verified active call"]
    end

    subgraph S4 ["4. Closed / Archived"]
        REJ["rejected<br>Failed review"]
        SUP["superseded<br>Replaced by v+1"]
        RET["retracted<br>Major error confirmed"]
    end

    CG -->|"gaps filled"| AIC
    CG -->|"review --decision amend"| APP
    CG -->|"review --decision defer"| DEF

    AIC -->|"start-review"| IR
    DEF -->|"start-review"| IR
    NR -->|"start-review"| IR

    AIC -->|"review (endorse / amend)"| APP
    IR -->|"review (endorse / amend)"| APP
    IR -->|"review (defer)"| DEF
    IR -->|"review (reject)"| REJ
    AIC -->|"review (reject)"| REJ

    APP -->|"blast-radius --flag-needs-review"| NR
    HA -->|"blast-radius --flag-needs-review"| NR
    IR -.->|"upstream change"| NR

    APP -->|"supersede"| SUP
    HA -->|"supersede"| SUP
    NR -->|"supersede"| SUP

    APP -->|"review --decision retract"| RET
    HA -->|"review --decision retract"| RET
    NR -->|"review --decision retract"| RET
```

### Statuses & Validation Rules

Each row below describes one allowed `status` value and what `cti_assess.py validate` checks when a record has that status.

| Status | What It Means | Required by `validate` |
| :--- | :--- | :--- |
| `collection-gap` | Stopped early because evidence cannot separate the options yet | At least 1 `collection_gaps[]` entry. `ai_judgment` / `effective_judgment` probability and confidence may stay `null`. |
| `ai-candidate` | AI-generated draft ready for human review | `provenance.author_type` in `ai \| hybrid`, `effective_judgment.set_by == "ai-unreviewed"`, and at least 1 `evidence[]` entry. |
| `human-authored` | Written directly by an analyst (no AI draft) | `provenance.author_type == "human"` and `effective_judgment.set_by == "human-authored"`. |
| `in-review` | Claimed for review, or waiting for additional reviewers | Optional `claim-review` entry appended by `start-review`. When `required_reviewers > 1`, stays `in-review` until that many distinct reviewers sign off after the latest `flag-needs-review`. |
| `deferred` | Parked for later (blocked collection or low priority) | Usually reached via `review --decision defer`; can re-enter `in-review` later with `start-review`. |
| `needs-review` | Flagged after an upstream assumption or source changed | Flagged manually or via `blast-radius --flag-needs-review` (`decision: "flag-needs-review"`, exempt from `verification`). |
| `endorsed` | Human accepted the AI call as written | At least 1 `reviews[]` entry with `decision: "endorse"` and tier-proportional `verification` (real `evidence_refs`, optional `alternative_considered` with a warning if omitted on `strict`, and every `high`-fragility KAC ID as a hard error for `strict` / warning otherwise), plus `effective_judgment.set_by == "human-endorsed"`. |
| `amended` | Human modified the claim, judgment, or ACH cells | At least 1 `reviews[]` entry with `decision: "amend"` and tier-proportional `verification` (real `evidence_refs`, plus optional `alternative_considered` with a warning if omitted on `strict`), plus `effective_judgment.set_by == "human-overridden"`. |
| `rejected` | Failed review or deemed out of scope | Reached via `review --decision reject`. Only `retract` is allowed afterward. |
| `superseded` | Replaced by a newer `v+1` record | Old record marked `superseded`; new record increments `version` and links back with `relationship: "supersedes"` and `target_id: "<ASM-ID>@v<old>"`. Terminal status. |
| `retracted` | Major error confirmed; kept for audit history only | At least 1 `reviews[]` entry (rationale documents the major error). Terminal status. |

### Lifecycle CLI Commands

Use these `python scripts/cti_assess.py` subcommands to move an assessment between statuses without editing JSON by hand:

| Command | What It Does | Allowed Starting Statuses |
| :--- | :--- | :--- |
| `start-review <file> [--reviewer <id>]` | Moves to `in-review` (optionally logs a `claim-review` entry) | `ai-candidate`, `needs-review`, `deferred` |
| `review <file> --decision endorse\|amend\|reject\|defer\|retract` | Logs a human review decision and updates `status` (or stays `in-review` if quorum is not yet met). Amending a `collection-gap` requires `--phia` and `--confidence`; `endorse` cannot be used directly on `collection-gap`. | Any non-terminal status (`superseded` and `retracted` are blocked; `rejected` only allows `retract`) |
| `blast-radius --target <ref> --dir <dir> --flag-needs-review` | Marks active dependent records as `needs-review` | `endorsed`, `amended`, `human-authored`, `in-review` |
| `supersede <file> --out <new.json> --reviewer <id> --rationale "..."` | Marks the old record `superseded` and creates a linked `v+1` draft (clears inherited model provenance unless `--keep-model-provenance` or `--model`/`--reasoning-effort`/`--execution-mode` flags are passed) | Any non-terminal status (`superseded` and `retracted` are blocked) |
| `stamp-provenance <file>... \| --dir <dir> [--auto] [--only-missing [--include-placeholders]] [--model ... --reasoning-effort ... --execution-mode ...]` | Deterministically stamps `model`, `reasoning_effort`, `model_source`, `execution_mode`, or `agent_id` from active session runtime (`--auto`), CLI flags, or per-run `ASHLAR_*` env vars (single file or batch) | Any non-terminal status (`--force` overrides on terminal statuses) |
| `resolve <file> --outcome confirmed\|falsified\|prevented-by-action\|indeterminate --note "..."` | Records the real-world outcome in `judgment.calibration` for accuracy tracking | Reviewed/active records by default (blocks `ai-candidate`, `in-review`, `rejected`, `retracted`, `collection-gap` unless `--force` is passed) |
| `serve --dir <dir> [--open]` | Starts the localhost HTML workbench & guided blind-review UI (auto read-only on `examples/` and `tests/fixtures/`) | Directory of assessment JSON files |
| `export-html <path> --output <out.html>` | Exports a portable, offline single-file HTML snapshot with copyable CLI commands (`--include-snapshots` optional) | Assessment file or directory |

Every mutating `claim-review`, `review`, `supersede`, and `flag-needs-review` entry attaches a chained `audit_hash` (`sha256:...`) so changes remain tamper-evident.

### Small-Team Git-PR Workflow (Zero-Server Multi-Reviewer Pattern)

Teams that want multi-reviewer governance without standing up a server can run Ashlar over a private Git repository (replace `assessments/` with `assessments/index.jsonl` in `.gitignore`):

1. **Branch and PR per assessment or batch:** Open a branch and pull request for each new assessment or source-intake fan-out batch, leaving AI drafts as `ai-candidate`.
2. **Optimistic locking on review:** Have the second reviewer check out the PR branch and run `review` with `--if-updated-at <updated_at>` so concurrent edits fail instead of silently overwriting each other.
3. **CI merge gate, gitignored index:** Keep `index.jsonl` gitignored as a derived L0 cache rebuilt locally or in CI (`index --dir assessments`), and run `validate assessments` in CI as a required merge gate.
4. **Local-only workbench:** Keep `serve` strictly single-user local (`127.0.0.1`); do not expose it as a shared team server.

---

## 3. Flexible Decision Context ("So What?")

Ashlar does not hardcode specific team names (`DE`, `IR`, `SOC`, etc.) inside the standard. Instead:
- The assessment records a generic **`decision_context`** (`consumers[]`, `decision_at_stake`, `decision_differential`: `high` | `moderate` | `low` | `none`, `if_leading_holds`, `if_alternative_holds`, optional `interim_posture`).
- The workspace's local requirements file (such as [requirements.md](../templates/requirements.md)) supplies the actual consumer names, decision stakes, scope, opt-in tooling, and optional PIR/governance defaults.
- When `tier: 3` is paired with `decision_differential: "low"` or `"none"`, `cti_assess.py validate` emits a warning to avoid spending heavy effort on a low-stakes question.

---

## 4. Transparent Review & Optional Anti-Anchoring Blind Mode

### Targeted Blind View (Canonical Visibility Matrix)

By default, present `python scripts/cti_assess.py render <file>` (or `--consumer` for a short stakeholder brief with the bottom line up front) so analysts can inspect the verdict, recommended action, and reasoning immediately and weigh in where needed. Choosing a review mode reflects an explicit **throughput vs. independence tradeoff**: transparent review maximizes speed and learning (at the cost of initial anchoring), while strict blind review protects independent judgment (at higher cognitive effort). When stakes are high (e.g., key incident attribution, close-call ACH ties, or QA sampling via `blind_audit_sample`), use `render <file> --blind` (`--strict-blind` alias; `--light-blind` opts into rapid triage), `review <file> --interactive`, or the opt-in **Start Blind Review** button inside `serve --dir <dir> --open` rather than expecting one mode to deliver both benefits for free.

| Element / SAT | `--blind` (Strict Default) | `--light-blind` | Full `render` / `--consumer` |
| :--- | :---: | :---: | :---: |
| `claim.statement`, `claim.narrative`, `ai_judgment`, `effective_judgment`, `routing_rationale` | Hidden | Hidden | Visible (`--consumer` hides AI diff & `routing_rationale`) |
| `decision_context` paths | Randomised `Path A`/`Path B` | Randomised `Path A`/`Path B` | Labelled (`If Leading`/`If Alternative`) |
| `evidence[].verified_by_human` `[x]` | Hidden (`[ ]`) | Hidden (`[ ]`) | Visible |
| `quality-of-info` `overall_quality` | Hidden | Visible | Visible |
| `ach` cell scores, `ai_reasoning`, overrides, pivotal hints | Hidden | Visible (leading-hypothesis labels hidden) | Visible (omitted in `--consumer`) |
| `cluster-diamond` alignments & relationship hypothesis | Blanked / hidden | Visible (leading conclusion hidden) | Visible (omitted in `--consumer`) |
| `chronology` events & lag notes | Visible | Visible | Visible (omitted in `--consumer`) |
| `deception-check` ratings, `overall_deception_likelihood`, `indicators_of_deception[]` | Blanked / hidden (notes visible) | Ratings & indicators visible | Visible (omitted in `--consumer`) |
| `scenario-foresight` `framing` & row order | Hidden + shuffled | Hidden + shuffled | Visible (omitted in `--consumer`) |
| `kac` local statements & `impact_if_wrong` | Hidden (counts only; IDs after reveal) | Statements visible (`impact_if_wrong` hidden) | Visible |
| `devils-advocacy` (embedded) | Omitted | Placeholder note only | Visible (omitted in `--consumer`) |
| `indicators-signposts` direction & target | Hidden (neutral observables only) | Hidden | Visible (table when tracking fields set) |
| `collection_gaps[].resolves` cluster-diamond enums | Masked (`[masked-hypothesis]`) | Visible | Visible |
| `links[]` directional relationships & notes | Masked (`[linked]`, notes hidden) | Visible | Visible |
| `provenance.skill_chain`, `model`, `reasoning_effort`, `model_source`, `execution_mode` | Hidden | Visible | Visible |
| `provenance.formal_workpaper_ref` | Hidden | Hidden | Visible (omitted in `--consumer`) |

*(Standalone `challenges` critiques containing only `devils-advocacy` remain visible in `--blind` mode.)*

### Documented Review Verification (`reviews[].verification`)

Replaces boolean checkboxes with verifiable, **tier-proportional** fields:
- `verified_evidence_refs`: exact `evidence[].id` list spot-checked by the reviewer (`minItems: 1`, validated against `evidence[]`; CLI shortcut `all` expands to every evidence ID)
- `reviewed_assumption_ids`: exact KAC/upstream assumption IDs reviewed (CLI shortcuts `high` and `all` expand to local `high`-fragility KAC IDs or all local + linked assumptions)
- `alternative_considered`: optional concise note (`10-300` chars if set) on the main competing explanation weighed (emits a soft warning if omitted on `strict` records)
- `unanchored_review`: boolean recording whether the reviewer reached their decision via `--blind` before revealing `ai_judgment`
- `blind_mode`: optional `"strict" | "light" | "none"` recording which blind mode was used before sign-off

| Verification Profile | Applies When | `verified_evidence_refs` | `alternative_considered` | Missing `high`-fragility KAC on `endorse` | `--interactive` default `--blind-mode` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`lightweight`** | Tier 1 (or unset tier with `decision_differential: low\|none`) and not escalated to `strict` | Required (`>= 1`) | Optional (`10-300` chars if set) | Warning | `light` |
| **`standard`** | Tier 2 internal (non-`high` differential) or unset tier with `moderate`/unset differential | Required (`>= 1`) | Optional (`10-300` chars if set) | Warning | `strict` |
| **`strict`** | Tier 3, `decision_differential: high`, `required_reviewers > 1`, or `external-tlp-*` clearance | Required (`>= 1`) | Optional (`10-300` chars if set; warns if omitted) | Hard error | `strict` |

In `review --interactive`, available evidence IDs are shown above the prompt, KAC/linked assumptions are listed with `[HIGH]` tags before the assumption prompt, and `--blind-mode` defaults automatically to `light` for `lightweight` records (`strict` otherwise).

### One-Command Cell Overrides

Run `cti_assess.py recalc-ach <file> --override E1:H1=I --reviewer analyst:name --reason "..."` to preserve AI scores, append `human_overrides[]`, and recalculate both `inconsistency_score` and `sensitivity`.

### Review & Accuracy Tracking (`cti_assess.py calibration`)

- **`process_audit` (primary day-to-day feedback loop):** Tracks override and decision rates, probability or confidence shifts up vs. down, `--blind` (`unanchored_review_count`) usage alongside review decisions so teams can spot blind vs. transparent divergence, cell/assumption overrides, and slices by agent (`by_agent`), model profile (`by_model`, keyed by `model@effort` or `unknown`), reviewer (`by_reviewer`), and claim type (`by_claim_type`). Because most CTI judgments lack immediate binary resolution, this operational loop is the main day-to-day signal for tuning workflows and catching model errors.
- **`outcome_brier` (exploratory / optional hook):** Calculates [Brier scores](../REFERENCES.md#brier-score-forecast-calibration) strictly across binary `confirmed` ($y=1$) and `falsified` ($y=0$) outcomes using UK PHIA midpoints (also sliced `by_agent` and `by_model`):
  $$\text{Brier} = \frac{1}{N} \sum_{i=1}^{N} (p_i - y_i)^2$$
  Best suited to short-horizon, cleanly resolvable claims (such as forecasted operational events or exposure checks), since attribution and clustering rarely yield clean binary ground truth and successful defensive warnings become `prevented-by-action`. Outcomes marked `prevented-by-action` or `indeterminate` are tracked separately inside `resolution_breakdown` so they do not distort calibration.

---

## 5. Probability & Confidence Reference (UK PHIA)

### Estimative Probability (`estimative_probability`)

Probability bands follow the [UK PHIA Probability Yardstick](../REFERENCES.md#uk-phia-probability-yardstick). The Brier midpoints below are standard midpoints of the official percentage bands used for [Brier Score](../REFERENCES.md#brier-score-forecast-calibration) calculations.

Always write `claim.statement` as a **direct, plain-fact statement without hedging words** (put likelihood in `estimative_probability`, not words like `"likely"`, `"unlikely"`, or `"may be"` inside the claim text) so `outcome: "confirmed"` maps unambiguously to $y = 1$ in Brier scoring. When a signpost does not point to a specific hypothesis (`target_hypothesis_id: null`), align its direction with `claim.statement` (for example, if the claim states a single incident, evidence of multiple victims `invalidates` the claim). When an assessment uses ACH, set `claim.tested_hypothesis_ids` to bind `estimative_probability` and Brier scoring explicitly to either a single hypothesis (e.g., `["H1"]`) or an intentional disjunctive union (e.g., `["H1", "H2"]`). Making that tested set explicit avoids ambiguity when mapping scalar PHIA probabilities and binary outcomes (`y = 1` iff the tested hypothesis set holds) onto a multi-hypothesis matrix.

| Schema Value | PHIA Term | Band | Brier Midpoint |
| :--- | :--- | :--- | :---: |
| `remote-chance` | Remote Chance | >0% to ≈5% | `0.025` |
| `highly-unlikely` | Highly Unlikely | ≈10% to ≈20% | `0.150` |
| `unlikely` | Unlikely | ≈25% to ≈35% | `0.300` |
| `realistic-possibility` | Realistic Possibility | ≈40% to <50% | `0.450` |
| `likely` | Likely *(Probable)* | ≈55% to ≈75% | `0.650` |
| `highly-likely` | Highly Likely | ≈80% to ≈90% | `0.850` |
| `almost-certain` | Almost Certain | ≈95% to <100% | `0.975` |

> **UK PHIA gap & 50/50 guidance:** The official UK PHIA Yardstick leaves gaps between bands (`5-10%`, `20-25%`, `35-40%`, `50-55%`, `75-80%`, `90-95%`). Choose the closest fitting band rather than inventing unmapped percentages, and explain any nuance inside `confidence_rationale`. Because `realistic-possibility` maps to `0.45` (<50%), true 50/50 toss-ups carry a slightly uneven Brier score (`0.3025` if confirmed vs. `0.2025` if falsified); keep that in mind when reviewing calibration results.

### Analytic Confidence (`analytic_confidence`)

Separating analytic confidence (`low` / `moderate` / `high`) from probability follows [US ICD 203](../REFERENCES.md#us-icd-203--icd-206) and [UK PHIA](../REFERENCES.md#uk-phia-probability-yardstick) guidance. The criteria below adapt those tiers to Ashlar's evidence and SAT checks.

| Level | Criteria |
| :--- | :--- |
| **`high`** | Multiple independent, credible/primary sources; minimal fragile assumptions; contradictions accounted for; no close-call ACH margin. |
| **`moderate`** | Credible sources or partial corroboration, but notable gaps, indirect evidence, close margins, or high-fragility assumptions remain. |
| **`low`** | Sparse, single-source, circular, or potentially deceptive reporting; heavy reliance on unverified assumptions. |
