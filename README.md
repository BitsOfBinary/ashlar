# Ashlar: Human-Anchored AI-Assisted CTI Assessments

> **ash·lar** *(noun)*: Finely dressed, squared masonry stone cut to fit together into load-bearing structures rather than piled as rough rubble. In CTI, Ashlar turns raw intelligence fragments and AI prose into uniform, interlocking, human-verified assessment blocks built to support real decisions.

A lightweight, **tool- and agent-agnostic**, context-lean working standard for empowering AI agents to perform **full, auditable Cyber Threat Intelligence (CTI) assessments**. It combines an **adaptive Structured Analytic Techniques (SATs) toolkit**, **explicit stops when key evidence is missing**, **neutral snapshot-backed evidence**, and **blind human review and sign-off**, while staying lean enough that agents can reason across dozens of assessments without blowing context windows.

> **Core thesis:** Stop treating an assessment as a flat document or a one-size-fits-all analytical checklist. Treat it as a **versioned, graph-linked analytical state object** where *hypothesis-neutral evidence*, *question-matched analytical outputs*, *the AI's initial call*, *saved source snapshots*, and *evidence-backed human sign-off* stay distinct and auditable.

---

## Why Ashlar?

AI agents can take on a much larger share of Cyber Threat Intelligence work: gathering reporting, mapping indicators, checking past assessments, and drafting structured analyses. That frees human analysts to spend their time on judgment, prioritisation, and acting on findings rather than assembling every draft from scratch.

Without structure, though, AI-generated reports are hard to trust and slow to review. Reviewers end up reading walls of prose, struggling to tell original reporting apart from articles repeating the same claim, getting anchored by a confident-sounding AI summary, and losing track of which downstream assessments depend on an assumption that later turns out to be wrong. Ashlar gives agents a structured format and repeatable workflow so they can do deeper threat intelligence work while producing records that humans can review quickly, challenge without bias, and revisit cleanly over time.

---

## How It Works: Three Separate Layers

```mermaid
flowchart TD
    subgraph S1["1. Evidence Sources"]
        E["External reports, TIPs, SIEM queries, or local files<br/>(plus optional hashed source snapshots)"]
    end

    subgraph S2["2. Structured Assessment (single JSON record)"]
        CTX["Decision Context & Neutral Evidence<br/>Who needs the answer, what changes, and facts without spin"]
        SAT["Question-Matched Analysis<br/>Only the SATs that fit the question + links to related records"]
        DRAFT["Draft Claim & AI Judgment<br/>Source-cited conclusion (kept separate from final call)"]
        GAP["Collection-Gap Stop<br/>Explicit pause when decisive evidence is missing"]

        CTX --> SAT
        SAT --> DRAFT
        SAT -. "missing decisive evidence" .-> GAP
    end

    subgraph S3["3. Human Review & Audit Log"]
        REV["Blind Human Review & Sign-Off<br/>Append-only decisions (endorse, amend, reject, defer)<br/>recording which evidence and assumptions were checked"]
        OUT["Audit & Calibration Trail<br/>AI-vs-human diff, accuracy tracking, and impact analysis"]
        REV --> OUT
    end

    E -->|"neutral facts + snapshots"| CTX
    DRAFT -->|"blind review brief"| REV
    GAP -. "collection tasking" .-> REV
```

- **Evidence Sources** hold links to original reporting, threat intelligence platforms, SIEM queries, or local files. Technical sources can also save a hashed local snapshot so reviewers and agents can inspect the exact source text later without copying raw dumps into the assessment itself.
- **Structured Assessment** is a single JSON record containing the decision context, the claim, the AI's draft judgment, only the Structured Analytic Techniques (SATs) that fit the question, any unresolved collection gaps, and links to related assessments or shared assumptions.
- **Human Review & Audit Log** records every human decision in an append-only list alongside what the reviewer actually checked. Keeping this separate from the draft prevents silent edits and makes it easy to compare AI calls against final human calls later.

---

## Core Guarantees (Enforced by Schema & CLI)

1. **Match the method to the question, and stop when evidence is missing.** The workflow picks only the analytical techniques that fit the question and the decision at stake. If the available evidence is not strong enough to support a call, the agent halts and records the specific collection gaps instead of guessing.
2. **Keep facts separate from interpretation.** Evidence is captured neutrally at extraction time, without tagging items as "supports" or "contradicts" upfront. Technical sources can also be saved as hashed local snapshots so reviewers and agents can inspect original text later without bloating the main file.
3. **AI drafts the assessment; humans approve the record.** Agents produce a full draft judgment (using separate probability and confidence scales), while any raw model scores stay separate from formal intelligence judgments. Nothing becomes an endorsed or amended assessment until a human signs off and notes which evidence, assumptions, and alternatives they checked.
4. **Catch circular reporting and close calls automatically.** Sources that simply repeat an earlier report are zero-weighted so the same claim is not counted twice. For competing-hypotheses tables, a deterministic script calculates the scores and flags narrow margins ("close calls"), warning when high confidence contradicts a close result.
5. **Preserve history and never overwrite the AI's original call.** When a human overrides or amends an assessment, both the AI's initial call and the human's final call remain side by side for audit and calibration. Significant updates mint a new version linked to the prior one instead of silently editing past records.
6. **Work with existing tools without a new database.** Ashlar is an **assessment standard and audit ledger, not an IOC-lookup or enrichment runner**. It sits alongside external collection/enrichment skill packs, MCP servers, and Threat Intelligence Platforms (TIPs) so findings produced elsewhere can be stored, stress-tested, blind-reviewed, and tracked in plain JSON files referencing OpenCTI, MISP, Vertex Synapse, STIX 2.1, SIEMs, or web URLs via standard URIs. Assessments can also link to shared assumptions in other assessments so teams can see what is affected if an upstream assumption breaks.

---

## Context-Window Optimisation (`L0` / `L1` / `L2`)

Threat intelligence archives grow quickly, and AI agents often need to scan dozens of past assessments to spot contradictions, reuse existing assumptions, or check whether new reporting affects earlier conclusions. Loading full write-ups, large hypothesis matrices, and raw source dumps for every record would quickly exhaust an agent's context window.

To avoid that, Ashlar splits data into three tiers: hot (`L0`), warm (`L1`), and cold (`L2`). Agents scan the compact index first to find relevant records and shared assumptions, read the warm assessment file for working context, and pull heavy workpapers or raw snapshots only when doing deep analysis on a specific assessment.

| Tier | Artefact | Typical Size | Purpose |
| :--- | :--- | :---: | :--- |
| **`L0` Hot** | `index.jsonl` | ~110-190 tok / record | Scan the archive cheaply, spot contradictions, and reuse shared assumptions |
| **`L1` Warm** | `<assessment>.json` | ~1.5k-4.5k tok / record | Read the claim, decision context, judgment diff, neutral evidence list, and inline Quality of Information (QoI) / SAT summaries |
| **`L2` Cold** | `workpapers/*.json`, `snapshots/*` | Loaded on demand | Pull full ACH matrices (>8 rows), raw source snapshots (deduplicated via `_hydrated_snapshot_same_as`), and extended notes only when needed |

---

## Quickstart

### 1. Kick Off an Assessment With Your AI Agent

Open this repository in any `SKILL.md` / `AGENTS.md`-compatible AI client (Antigravity, Claude Code, Codex, Gemini CLI, Cursor, etc.), or copy `.agents/skills/` into your own workspace. Ashlar defaults to **OSINT and user-supplied inputs only**; optionally edit [templates/requirements.md](templates/requirements.md) to declare your consumers, scope, and any configured tools.

Ask a plain-language threat intelligence question (naming `cti-assess` explicitly is optional in AI clients that auto-discover skills or `AGENTS.md`, and useful when forcing invocation):

- **Threat actor activity:** `"Is APT41 still active? Focus on the last 12 months of public reporting for our IR and detection teams."`
- **Indicator / artefact clustering:** `"Are these indicators and artefacts one threat actor, or multiple ones?"` *(paste IOCs, URLs, or attach local files)*
- **External report or dossier audit:** `"Use cti-assess to audit this vendor blog / enrichment dossier and check for circular reporting: [link or file]"`
- **On-demand critique:** `"Run Devil's Advocacy on examples/unc6201-grimbolt-attribution.json (ASM-2026-002)."`

**What happens next:**
1. **Quick scoping:** If critical context is missing (e.g., ambiguous artefacts, timeframe, or decision stakes), the agent asks 1-2 brief clarifying questions. Otherwise, it states reasonable inferred defaults and gets started.
2. **Adaptive analysis (or clean halt):** The agent extracts hypothesis-neutral facts, runs only the SATs that fit your question, and computes any ACH scores deterministically via `recalc-ach`. If evidence is missing or non-diagnostic, it halts with `status: "collection-gap"` and lists what is needed instead of guessing.
3. **Saved to `assessments/` by default:** Draft JSON records are saved in `assessments/` along with raw staged inputs/dossiers (`inputs/`, automatically skipped by `validate` and `index`), local snapshots (`snapshots/`), workpapers (`workpapers/`), and the local `index.jsonl`. That folder is just the default; tell your agent to use another directory or pass `--dir <path>` to the CLI if you prefer to store outputs elsewhere. `assessments/` is created on demand and **gitignored by default** so internal or Traffic Light Protocol [TLP]-restricted CTI is not committed accidentally (remove `assessments/` from `.gitignore` if your team uses a private fork as a Git-tracked archive).
4. **Blind-first human review:** The agent validates the record and shows the **strict** unanchored `render --blind` brief first (see [docs/methodology.md §4](docs/methodology.md#4-anti-anchoring-human-audit-workflow) for the canonical strict vs. `--light-blind` visibility matrix) before revealing `ai_judgment`, so you can record your decision via `review` (or `review --interactive`).

### 2. Setup, Optional Dependencies, and CLI Quickstart

Requires **Python 3.10+**. JSON workflows run on the pure standard library (`python scripts/cti_assess.py ...`, or `python3` on macOS/Linux). For full JSON Schema Draft 2020-12 validation (`jsonschema`) and the `cti-assess` console command, install editably:

```sh
python -m pip install -e ".[full]"
python -m unittest discover -s tests -q
```

Common commands (use forward slashes across Windows, macOS, and Linux):

```sh
python scripts/cti_assess.py validate examples
python scripts/cti_assess.py snapshot path/to/raw.md --out assessments/snapshots/ASM-2026-010-E1.md --relative-to assessments
python scripts/cti_assess.py index --dir examples --stats
python scripts/cti_assess.py query --dir examples --fragile-only --active-only --format table
python scripts/cti_assess.py project examples/unc6201-grimbolt-attribution.json --level l2 --neutral
python scripts/cti_assess.py blast-radius --target "ASM-2026-002#A3" --dir examples   # #A3 targets assumption A3 on ASM-2026-002
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --blind
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --consumer
python scripts/cti_assess.py review examples/unc6201-grimbolt-attribution.json --decision amend --reviewer analyst:you --confidence moderate --rationale "Adjusted confidence after source review" --verified-evidence E6,E8 --reviewed-assumptions A1 --alternative-considered "Direct UNC5221 evolution remains plausible" --unanchored --dry-run
python scripts/cti_assess.py export-stix examples/unc6201-grimbolt-attribution.json
python scripts/cti_assess.py eval examples
python scripts/cti_assess.py calibration --dir tests/fixtures
```

Run `python scripts/cti_assess.py --help` to see all available subcommands (including lifecycle commands `start-review`, `supersede`, `resolve`, and `recalc-ach`).

### 3. Agent-Agnostic SAT Skills (`.agents/skills/`)
Composable skills in open `SKILL.md` format (Antigravity, Claude Code, Codex, Gemini CLI, Cursor, or custom Python/MCP orchestrators):
- `cti-assess`: Adaptive Lead Analyst Router (`decision_context`, `L0` assumption dedup, explicit `collection-gap` stops, blind review)
- `cti-sat-quality-of-info`: Hypothesis-neutral extraction, source reliability/credibility, circularity (`derived_from`), deception flags
- `cti-sat-ach`: Falsification-first ACH with Null hypothesis, `zero-circular` enforcement, `independence_group`, and `sensitivity` diagnostics
- `cti-sat-clustering`: Diamond Model intrusion clustering (`cluster-diamond`) for handoffs, shared tooling, and merge/split decisions
- `cti-sat-chronology`: Timeline & reporting-lag analysis (`chronology`) separating event time, precision, reporting lag, and sequence gaps
- `cti-sat-deception`: Structured deception detection (`deception-check`: Motive/Opportunity/Means [MOM], Past Opposition Practices [POP], Manipulability of Sources [MOSES], Evaluation of Evidence [EVE]) for false flags, spoofing, or staged OSINT
- `cti-sat-scenarios`: Foresight & scenario analysis (`scenario-foresight`: `baseline`, `plausible-alternative`, `wildcard`)
- `cti-sat-kac`: Key Assumptions Check (KAC) with `L0` deduplication, `fragility`, and anchorable IDs
- `cti-sat-devils-advocacy`: Same-evidence counter-narrative & flip conditions
- `cti-sat-indicators-signposts`: Observable future signposts linked to SIEM/EDR/OpenCTI/MISP/Synapse monitoring URIs

---

## Repository Guide

| Document / Path | Purpose |
| :--- | :--- |
| [AGENTS.md](AGENTS.md) | Thin workspace routing file telling AI agents to trigger `cti-assess`, save drafts to `assessments/` (gitignored via [.gitignore](.gitignore)), scope terse prompts, and present `--blind` briefs first |
| [docs/tradecraft.md](docs/tradecraft.md) | How Ashlar builds on existing CTI standards (STIX, TIPs, Diamond Model, SATs, PROV, PHIA, ICD 203/206) and what gaps it fills |
| [docs/methodology.md](docs/methodology.md) | Human analyst & governance guide: lifecycle states, blind review, tier-proportional verification, calibration, and UK PHIA scales |
| [docs/schema.md](docs/schema.md) | Field-by-field guide to the JSON format, SAT artefact types, snapshots, and platform URI conventions |
| [docs/ai-execution.md](docs/ai-execution.md) | Agentic execution guide: 4-phase drafting pipeline, SAT routing, corroboration permissions, L0/L1/L2 budgets, ACH maths, and interop |
| [schema/assessment.schema.json](schema/assessment.schema.json) | Formal JSON Schema used to validate every assessment file |
| [scripts/cti_assess.py](scripts/cti_assess.py) | Command-line tool (Python stdlib-first) to validate, snapshot, index, render blind reviews, record decisions, check impact, and track calibration |
| [templates/](templates/) | Starter JSON templates for Tier 1-3 assessments, [templates/README.md](templates/README.md), and an editable [requirements.md](templates/requirements.md) workspace context template |
| [examples/](examples/) | Real-world example assessments, saved source snapshots, ACH workpapers, and a walkthrough guide ([worked-example-assessment.md](examples/worked-example-assessment.md)) |
| [tests/](tests/) | Automated test suite and synthetic fixtures verifying schema rules, snapshots, blind rendering, sensitivity maths, and calibration |
| [REFERENCES.md](REFERENCES.md) | Links to primary sources and specifications for every referenced intelligence and data standard |

---

## License

Released under the [MIT No Attribution (MIT-0)](LICENSE) license — free to use, modify, redistribute, and copy into internal or commercial workflows without attribution.
