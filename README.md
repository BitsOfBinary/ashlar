<h1><picture><source media="(prefers-color-scheme: dark)" srcset="assets/ashlar-icon-dark.svg" /><img src="assets/ashlar-icon.svg" alt="" width="28" height="28" align="absmiddle" /></picture> Ashlar: Human-Anchored AI-Assisted CTI Assessments</h1>

[![CI](https://github.com/BitsOfBinary/ashlar/actions/workflows/ci.yml/badge.svg)](https://github.com/BitsOfBinary/ashlar/actions/workflows/ci.yml) [![License: MIT-0](https://img.shields.io/badge/License-MIT--0-blue.svg)](LICENSE) [![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)

> **ash·lar** *(noun)*: Finely dressed, squared masonry stone cut to fit together into load-bearing structures rather than piled as rough rubble. In CTI, Ashlar turns raw intelligence fragments and AI prose into uniform, interlocking, human-verified assessment blocks built to support real decisions.

Ashlar is an open, local-first, zero-server workflow for AI-assisted Cyber Threat Intelligence (CTI) assessments. It turns raw reporting into structured, evidence-cited briefs with deterministic scoring, explicit collection-gap stops, and auditable human sign-off.

> **You never write or hand-edit the JSON.** Your AI agent maintains the structured assessment record behind the scenes; you interact through plain chat, rendered Markdown briefs, and the local web workbench.

---

## Why Not Just Prompt ChatGPT or Claude?

Pasting two vendor blogs into a chat window produces fluent prose fast, but fails in predictable ways on real CTI work. Ashlar replaces prompt-hoping with repeatable checks:

| What Goes Wrong With Vanilla Prompting | What Ashlar Enforces Instead | Worked Example |
| :--- | :--- | :--- |
| **Treats reposts as corroboration.** Three articles summarizing the same report look like three independent sources. | Tags derivative items with `derived_from`, zero-weights circular rows, and reports `unique_source_count` separately from total evidence count. | [`ASM-2026-001` PromptLock](examples/promptlock-circularity-audit.json) (`superseded` v1 → [`v2 amended`](examples/promptlock-circularity-audit-v2.json)) |
| **Writes confidently on tied or thin evidence.** Fluent prose picks a favorite narrative even when the facts cannot separate two explanations. | Runs deterministic ACH scoring (`recalc-ach`), flags exact ties and narrow margins (`close_call: true`), and highlights single-vendor concentration. | [`ASM-2026-002` UNC6201 / GRIMBOLT](examples/unc6201-grimbolt-attribution.json) (`H1=0` vs. `H2=0` tie across 1 unique source, `GTIG`) |
| **Guesses instead of stopping.** Picks a merge/split verdict even when decisive infrastructure or operator pivots are missing. | Halts cleanly at `status: "collection-gap"` with concrete gaps while *still* providing a no-regrets `interim_posture` for SOC/IR. | [`ASM-2026-004` UNC6040 → UNC6240](examples/unc6040-unc6240-handoff-gap.json) (halted pending infra, wallet, and OAuth pivots) |
| **Forgets what depends on old assumptions.** When an upstream claim breaks, nobody knows which downstream calls are affected. | Links assessments to stable assumption anchors (`ASM-ID#A#`) so one `blast-radius` command flags affected downstream records. | [`ASM-2026-002#A3`](examples/unc6201-grimbolt-attribution.json) → [`ASM-2026-003` Hunt Prioritisation](examples/virtualization-hunt-prioritization.json) |

For full before-vs.-after walkthroughs and the two-cell `recalc-ach --override` tie-breaker on `ASM-2026-002`, see [worked-example-assessment.md](examples/worked-example-assessment.md#before-vs-after-vanilla-prompting-vs-ashlar--human-overrides).

---

## Quickstart

### 1. Run an Assessment in Your AI Client

Open this repository in any `SKILL.md` / `AGENTS.md`-compatible AI client (Antigravity, Claude Code, Codex, Gemini CLI, Cursor), or copy `.agents/skills/` into your own workspace. Ashlar defaults to OSINT and user-supplied inputs; optionally edit [templates/requirements.md](templates/requirements.md) to declare your consumers, scope, and configured tools.

Try a plain-language prompt:
- **Daily triage (Tier 1):** `"Does this vendor ClickFix overview introduce anything novel that changes our current sprint or playbooks? [link or file]"`
- **Investigation / clustering (Tier 2–3):** `"Are these indicators and artefacts one threat actor, or multiple ones?"` *(paste IOCs, URLs, or attach local files)*
- **Source intake fan-out:** `"Process this vendor blog against templates/requirements.md and run all relevant assessments from the shared source pack: [link or file]"`

**What happens next:**
1. **Quick scoping:** If critical context (artefacts, timeframe, or decision stakes) is missing, the agent asks 1–2 brief clarifying questions; otherwise it states inferred defaults and proceeds.
2. **Neutral capture & adaptive analysis:** The agent saves hypothesis-neutral evidence, runs only the SATs that fit the question (or halts at `status: "collection-gap"`), and writes drafts under `assessments/` (gitignored by default so internal or TLP-restricted CTI is not committed accidentally).
3. **Review & sign-off:** A transparent Markdown brief is rendered by default so you can read, learn, and weigh in. For high-stakes or contested calls, switch to `--blind` review (or **Try Blind Review** in the local web UI) before signing off.

### 2. Explore Locally (Web UI & CLI)

Requires **Python 3.10+** (pure standard library; use `python3` on macOS/Linux). Optionally run `python -m pip install -e ".[full]"` for full JSON Schema Draft 2020-12 validation and the `cti-assess` console command.

```sh
python scripts/cti_assess.py serve --dir examples --open              # interactive local workbench (read-only on examples/)
python scripts/cti_assess.py validate examples                        # verify schema, snapshots, and ACH math
python scripts/cti_assess.py verify examples                          # run formal epistemic coherence checks
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --consumer
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --blind
```

<details>
<summary><strong>More CLI commands</strong></summary>

```sh
python scripts/cti_assess.py init --tier 2 --out assessments/my-assessment.json
python scripts/cti_assess.py validate assessments/my-assessment.json --strict
python scripts/cti_assess.py recalc-ach examples/unc6201-grimbolt-attribution.json --override E6:H1=I --override E8:H1=I --reviewer analyst:you --reason "Test sensitivity" --dry-run
python scripts/cti_assess.py review examples/unc6201-grimbolt-attribution.json --interactive --dry-run
python scripts/cti_assess.py snapshot path/to/raw.md --out assessments/snapshots/ASM-2026-010-E1.md --relative-to assessments
python scripts/cti_assess.py index --dir examples --stats
python scripts/cti_assess.py query --dir examples --fragile-only --active-only --format table
python scripts/cti_assess.py query --dir examples --active-only --open-signposts --format table
python scripts/cti_assess.py query --dir assessments --requirement PIR-03 --format table
python scripts/cti_assess.py query --dir assessments --source <domain-or-grp:name> --format table
python scripts/cti_assess.py project examples/unc6201-grimbolt-attribution.json --level l2 --neutral
python scripts/cti_assess.py blast-radius --target "ASM-2026-002#A3" --dir examples
python scripts/cti_assess.py export-stix examples/unc6201-grimbolt-attribution.json
python scripts/cti_assess.py export-html examples --output assessments/ashlar-demo.html
python scripts/cti_assess.py eval examples
python scripts/cti_assess.py calibration --dir tests/fixtures
```

Non-interactive review flags:

```sh
python scripts/cti_assess.py review examples/unc6201-grimbolt-attribution.json --decision amend --reviewer analyst:you --confidence moderate --rationale "Adjusted confidence after source review" --verified-evidence E6,E8 --reviewed-assumptions A1 --alternative-considered "Direct UNC5221 evolution remains plausible" --unanchored --dry-run
```

Run `python scripts/cti_assess.py --help` for the full command list (including `start-review`, `supersede`, `stamp-provenance`, and `resolve`).

</details>

---

## What It Looks Like

Ashlar renders a **transparent brief** by default so analysts can read, learn, and weigh in quickly, or run `serve --dir examples --open` to inspect drafts in the interactive local workbench. When stakes are high or a call is contested, switch on `--blind` to hide AI conclusions and scores until you form an independent judgment first.

![Ashlar local web workbench showing the transparent review view for ASM-2026-001 v2, including the human amendment diff and verified outcome](assets/ashlar-promptlock-amended-dark.png)

*Transparent review view for `ASM-2026-001` v2 in the local web workbench: the verdict, evidence citations, verified outcome, and original AI call stay visible alongside the human amendment.*

<details>
<summary><strong>More workbench views (strict blind review, ACH matrix, and dependency graph)</strong></summary>

![Ashlar local web workbench in strict blind review mode for ASM-2026-002, hiding the AI verdict and randomizing decision paths](assets/ashlar-blind-review-dark.png)

*Strict blind review mode for `ASM-2026-002`: AI conclusions are hidden, decision paths are randomized, and at least one source must be spot-checked before revealing the AI draft.*

![Ashlar ACH hypotheses and evidence matrix for ASM-2026-002 showing the 0-0 tie between H1 and H2](assets/ashlar-ach-matrix-dark.png)

*ACH matrix for `ASM-2026-002`: surfaces the exact `0`–`0` tie between `H1` and `H2` alongside single-vendor (`grp:gtig-mandiant`) tags.*

![Ashlar dependency graph tracing assumption ASM-2026-002#A3 to downstream assessment ASM-2026-003](assets/ashlar-graph-blast-radius-dark.png)

*Dependency graph and impact panel tracing assumption `ASM-2026-002#A3` to downstream hunt prioritisation assessment `ASM-2026-003`.*

</details>

Excerpt from `python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --consumer`:

```markdown
# ASM-2026-002 (v1) - Attribution - [CONSUMER BRIEF]

**Status:** `ai-candidate` | **Tier:** `3` | **Effective PHIA:** Realistic Possibility (≈40% to <50%) (`realistic-possibility`) | **Confidence:** `low` | **Set By:** `ai-unreviewed`

> **WARNING - UNREVIEWED AI DRAFT:** Pending human verification and sign-off. Do not distribute externally or trigger high-impact actions without analyst review.

## Claim & Grounded Narrative
> UNC6201 represents a direct tooling evolution of UNC5221 (BRICKSTORM) rather than a distinct PRC-nexus cluster sharing a quartermaster pipeline.

Public GTIG/Mandiant reporting links UNC6201 to active CVE-2026-22769 zero-day exploitation on Dell RecoverPoint since mid-2024 [E3], deploying SLAYSTYLE, BRICKSTORM, and native-AOT C# GRIMBOLT [E1, E5, E7] with ESXi Ghost NICs and iptables SPA [E4]. ... Scoring GTIG's provisional cluster split [E6] and omitted infrastructure links [E8] as non-diagnostic leaves direct evolution (H1=0) tied with distinct quartermaster-supplied clustering (H2=0), consistent with documented PRC contractor sharing [E9] and keeping direct evolution at realistic possibility with low confidence on single-vendor GTIG reporting.

## Key Sources & Evidence
**Unique Independent Sources:** `1` (from `9` evidence items; single-source concentration: review corroboration gaps)

| ID | Source | Grade | Summary |
| :--- | :--- | :--- | :--- |
| `E1` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day) | primary · B2 | Starting around September 2025, UNC6201 transitioned from older BRICKSTORM binaries to GRIMBOLT, a C# native-AOT backdoor, on compromised Dell RecoverPoint appliances. |
| `E6` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#cluster-overlap) | primary · B2 · assertion | GTIG/Mandiant explicitly cited 'notable overlaps' in tradecraft, tooling, and operational focus with UNC5221 while maintaining UNC6201 as a distinct cluster. |
| `E8` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#infrastructure-caveat) | primary · B2 | Public reporting discloses zero shared C2 infrastructure, cryptographic keys, or registrar records directly tying UNC6201 operations to historical UNC5221 infrastructure. |
...

## SAT: Key Assumptions Check (KAC)
- **`ASM-2026-002#A1`** (fragility: `high`, status: `unverified`): Overlapping BRICKSTORM/GRIMBOLT and hypervisor tradecraft reflects direct single-cluster evolution rather than shared quartermaster supply across distinct clusters.

## SAT: Indicators & Signposts
- **`S1`** (`strengthens` → Direct UNC5221 Tooling Evolution): Second independent victim set exhibits GRIMBOLT with C2 infrastructure, TLS fingerprints, or registrar accounts overlapping historical UNC5221 BRICKSTORM ops.
```

<details>
<summary><strong>Preview strict blind review output (<code>render --blind</code>)</strong></summary>

```markdown
# ASM-2026-002 (v1) - [UNANCHORED BLIND REVIEW VIEW - STRICT]

**Status:** `ai-candidate` | **Tier:** `3` | **Claim Type:** `attribution`

> *Strict blind mode: AI probability, confidence, narrative, ACH cell scores/reasoning, pivotal row hints, local KAC statements, non-ACH AI ratings/framings, Devil's Advocacy, directional links, model provenance, and skill_chain are hidden until reveal.*

**Question:** Is the UNC6201 Dell RecoverPoint zero-day (CVE-2026-22769) and GRIMBOLT campaign a direct tooling evolution of UNC5221 (BRICKSTORM), a distinct PRC-nexus cluster sharing a quartermaster/tooling pipeline, or shared/leaked appliance tooling?

## Evidence & Source Grading (Hypothesis-Neutral)
**Unique Independent Sources:** `1` (from `9` evidence items; single-source concentration: review corroboration gaps)
...

## SAT: Analysis of Competing Hypotheses (ACH) *(workpaper: `workpapers/ASM-2026-002.ach.json`)*

| Ev | Wt | `H1` | `H2` | `H3` | AI Reasoning / Overrides |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `E1` | `high` `[grp:gtig-mandiant]` | ` ` | ` ` | ` ` | *(hidden in strict-blind mode)* |
| `E2` | `medium` `[grp:gtig-mandiant]` | ` ` | ` ` | ` ` | *(hidden in strict-blind mode)* |
...

## SAT: Key Assumptions Check (KAC)
> *3 local key assumption(s) hidden in strict-blind mode (high: 1, medium: 2) to avoid telegraphing the AI's leading call. Inspect statements in Stage 2 after recording your blind call.*

## SAT: Indicators & Signposts
> *Signpost direction and target hypothesis hidden in blind mode to prevent anchoring.*
```

</details>

---

## How It Works & Guardrails

```mermaid
flowchart TD
    subgraph S1 ["1. Evidence Sources"]
        E["External reports, TIPs, SIEM queries, or local files<br>(plus optional hashed source snapshots)"]
    end

    subgraph S2 ["2. Structured Assessment - Single JSON Record"]
        CTX["Decision Context & Neutral Evidence<br>Who needs the answer, what changes, and facts without spin"]
        SAT["Question-Matched Analysis<br>Only the SATs that fit the question + links to related records"]
        DRAFT["Draft Claim & AI Judgment<br>Source-cited conclusion (kept separate from final call)"]
        GAP["Collection-Gap Stop<br>Explicit pause when decisive evidence is missing"]

        CTX --> SAT
        SAT --> DRAFT
        SAT -.->|"missing decisive evidence"| GAP
    end

    subgraph S3 ["3. Human Review & Audit Log"]
        REV["Human Review & Sign-Off<br>(Transparent by default; optional --blind)<br>Append-only decisions (endorse, amend, reject, defer)<br>recording which evidence and assumptions were checked"]
        OUT["Audit & Calibration Trail<br>AI-vs-human diff, accuracy tracking, and impact analysis"]
        REV --> OUT
    end

    E -->|"neutral facts + snapshots"| CTX
    DRAFT -->|"brief (or --blind)"| REV
    GAP -.->|"collection tasking"| REV
```

Ashlar is an executable tradecraft harness and audit ledger, not an IOC-lookup or enrichment runner, designed to sit alongside external TIPs, MCP servers, and SIEMs using standard URIs.

### Progressive Rigor
- **Tier 1 - Daily triage:** Plain-language chat with `quality-of-info` only and zero heavy SAT overhead (e.g., [clickfix-lure-triage.json](examples/clickfix-lure-triage.json)).
- **Tier 2 - Compounding memory:** Saved records feed a compact local index (`index.jsonl`) and assumption graph (`blast-radius`) so your AI stops contradicting prior calls and flags affected downstream work when assumptions break.
- **Tier 3 - Opt-in rigor & hooks:** Strict `--blind` review, deterministic ACH matrices, `export-stix` (STIX 2.1), `team_governance`, and `calibration` (`process_audit` and `outcome_brier`) activate only when stakes warrant them.

For the 10 composable SAT skills in `.agents/skills/`, the 4-phase adaptive pipeline, and the `L0` / `L1` / `L2` context-window budget, see [docs/ai-execution.md](docs/ai-execution.md).

### What Ashlar Enforces (and What It Doesn't)
- **Mechanically enforced:** deterministic ACH math and tie/close-call flags, `zero-circular` weighting of `derived_from` sources, SHA-256 snapshot verification, hard `collection-gap` halts (`null` probability/confidence), strict `--blind` hiding of AI conclusions/scores before review, and append-only chained `audit_hash` review logs (local accidental-edit integrity, not multi-user cryptographic tamper-proofing).
- **Still requires human judgment:** SATs are inspectable audit scaffolds, not debiasing magic or base-rate models. Transparent vs. `--blind` review is a deliberate speed-vs.-independence tradeoff, and phase-locking (especially in single-chat clients without isolated subagents) gives auditability and friction against lazy backfilling rather than true cognitive blindness.

---

## Documentation & Repository Guide

| Path | Purpose |
| :--- | :--- |
| [AGENTS.md](AGENTS.md) | Workspace routing rules instructing AI agents to use `cti-assess`, save drafts to `assessments/`, and obey OPSEC/TLP boundaries |
| [docs/tradecraft.md](docs/tradecraft.md) | How Ashlar aligns with existing CTI standards (STIX, Diamond Model, SATs, PROV, PHIA, ICD 203/206) and what gaps it fills |
| [docs/methodology.md](docs/methodology.md) | Lifecycle states, blind-review visibility matrix, tier-proportional verification, calibration, and UK PHIA scales |
| [docs/schema.md](docs/schema.md) | Field-by-field JSON guide, SAT artefact types, local snapshots, and platform URI conventions |
| [docs/ai-execution.md](docs/ai-execution.md) | 4-phase adaptive pipeline, SAT skill routing, corroboration permissions, `L0`/`L1`/`L2` budgets, ACH math, and portability |
| [docs/formal-verification.md](docs/formal-verification.md) | Standalone `epistemic` (`.epi`) language, CTI prelude, Core 4 solvers, and Phase 2 formal workpaper sync |
| [schema/assessment.schema.json](schema/assessment.schema.json) | Formal JSON Schema used to validate every assessment file |
| [scripts/cti_assess.py](scripts/cti_assess.py) | Stdlib-first CLI to initialize, validate, snapshot, index, render, review, export, and serve assessments |
| [templates/](templates/) | Starter Tier 1–3 JSON templates, [templates/README.md](templates/README.md), and editable [requirements.md](templates/requirements.md) |
| [examples/](examples/) | Real-world Tier 1–3 example assessments, snapshots, workpapers, and [worked-example-assessment.md](examples/worked-example-assessment.md) |
| [tests/](tests/) | Automated test suite and fixtures covering schema rules, snapshots, blind rendering, ACH sensitivity, and calibration |
| [REFERENCES.md](REFERENCES.md) | Primary sources and specifications for referenced intelligence and data standards |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting instructions, security model, and trust boundaries |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local dev setup, verification checklist, and repository invariants for contributors |

---

## License

Released under the [MIT No Attribution (MIT-0)](LICENSE) license: free to use, modify, redistribute, and copy into internal or commercial workflows without attribution.
