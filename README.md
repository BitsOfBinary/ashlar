# Ashlar: Human-Anchored AI-Assisted CTI Assessments

> **ash·lar** *(noun)*: Finely dressed, squared masonry stone cut to fit together into load-bearing structures rather than piled as rough rubble. In CTI, Ashlar turns raw intelligence fragments and AI prose into uniform, interlocking, human-verified assessment blocks built to support real decisions.

An **open, local-first, zero-dependency (no server or database), agent-agnostic executable tradecraft harness and reference implementation** for AI-assisted **Cyber Threat Intelligence (CTI) assessments**. Centered on the solo and small-team epistemic loop—**neutral evidence capture**, **adaptive Structured Analytic Techniques (SATs)**, **explicit `collection-gap` halts with `interim_posture`**, **assumption-level `blast-radius` links**, and **human audit**—it stays lean enough that agents can reason across dozens of assessments without blowing context windows.

> **You never write or hand-edit the JSON.** Your AI agent maintains the structured assessment record behind the scenes; you interact through plain chat and rendered Markdown briefs.

---

## Why Not Just Prompt ChatGPT or Claude?

Pasting two vendor blogs into a chat window produces readable prose fast, but it fails in predictable ways on real CTI work. Ashlar replaces prompt-hoping with repeatable checks and real worked examples:

| What Goes Wrong With Vanilla AI Prompting | What Ashlar Enforces Instead | Worked Example |
| :--- | :--- | :--- |
| **Treats reposts as corroboration.** Three articles summarizing the same report look like three independent sources. | Tags derivative items with `derived_from`, zero-weights circular rows, and reports `unique_source_count` separately from total evidence count. | [`ASM-2026-001` PromptLock](examples/promptlock-circularity-audit.json) (`superseded` v1 → [`v2 amended`](examples/promptlock-circularity-audit-v2.json) after NYU Tandon clarified it was a lab prototype) |
| **Writes confidently on tied or thin evidence.** Fluent prose picks a favorite narrative even when the facts cannot separate two explanations. | Runs deterministic ACH scoring (`recalc-ach`), flags exact ties and narrow margins (`close_call: true`), and highlights single-vendor concentration. | [`ASM-2026-002` UNC6201 / GRIMBOLT](examples/unc6201-grimbolt-attribution.json) (`H1=0` vs. `H2=0` tie across 1 unique source, `GTIG`) |
| **Guesses instead of stopping.** Asks for a merge/split verdict even when decisive infrastructure or operator pivots are missing. | Halts cleanly at `status: "collection-gap"` with concrete gaps while *still* providing a no-regrets `interim_posture` for SOC/IR. | [`ASM-2026-004` UNC6040 → UNC6240](examples/unc6040-unc6240-handoff-gap.json) (halted pending infra, wallet, and OAuth log pivots) |
| **Forgets what depends on old assumptions.** When an upstream claim breaks, nobody knows which downstream calls are affected. | Links assessments to stable assumption anchors (`ASM-ID#A#`) so one `blast-radius` command flags affected downstream records. | [`ASM-2026-002#A3`](examples/unc6201-grimbolt-attribution.json) → [`ASM-2026-003` Hunt Prioritisation](examples/virtualization-hunt-prioritization.json) |

---

## Before vs. After — And Where the Human Still Steps In

The sharpest proof of a human-anchored workflow isn't a polished zero-warning demo—it's catching real failure modes and showing where analyst judgment still flips the result (full CLI walkthroughs in [worked-example-assessment.md](examples/worked-example-assessment.md#before-vs-after-vanilla-prompting-vs-ashlar--human-overrides)):

- **Circularity catch + human amendment ([`ASM-2026-001` PromptLock v1 → v2](examples/promptlock-circularity-audit-v2.json)):** A vanilla prompt reads ESET's VirusTotal note alongside trade-press and forum reposts as multi-source confirmation of an active ransomware threat. Ashlar v1 tags reposts `derived_from: ["E1"]` (`unique_source_count: 2`, `unlikely`/`low`, sprint stays intact), and when NYU Tandon's `arXiv:2508.20444` clarifies it was a lab prototype, v2 triggers `S2`, records a human `amend` (`remote-chance`/`high`, `outcome: "falsified"`), and preserves the original `ai_judgment`.
- **Honest halt + operational continuity ([`ASM-2026-004` UNC6040 → UNC6240](examples/unc6040-unc6240-handoff-gap.json)):** A vanilla prompt fluently picks merge or split despite missing operator, wallet, and C2 links. Ashlar halts at `status: "collection-gap"` (`null`/`null`) with concrete gaps `CG1`–`CG3` *and* gives SOC/IR a no-regrets `interim_posture` (OAuth allow-listing, Data Loader limits, bulk-query alerting) right away.
- **Two-cell human override breaks a tie ([`ASM-2026-002` UNC6201 / GRIMBOLT](examples/unc6201-grimbolt-attribution.json)):** Flipping just two subjective LLM cells from `N` to `I` turns an exact `0–0` tie into a narrow `H2` lead and flags single-vendor dominance (`gtig-mandiant`):
  ```sh
  python scripts/cti_assess.py recalc-ach examples/unc6201-grimbolt-attribution.json --override E6:H1=I --override E8:H1=I --reviewer analyst:you --reason "Test vendor-split and missing-infra sensitivity" --dry-run
  ```

---

## What It Actually Looks Like

By default, Ashlar presents the **transparent assessment** (verdict, recommended action, and grounded reasoning) so analysts can quickly read and learn from the AI's work—and weigh in where needed. When stakes are high or a call is contested, switch on the **optional strict blind review** (`render --blind` or **Try Blind Review** in `serve`) to hide the AI's conclusion until you form an independent judgment first. Here is a real excerpt from `python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --blind`:

```markdown
# ASM-2026-002 (v1) — [UNANCHORED BLIND REVIEW VIEW — STRICT]

**Status:** `ai-candidate` | **Tier:** `3` | **Claim Type:** `attribution`

> *Strict blind mode: AI probability, confidence, narrative, ACH cell scores/reasoning, pivotal row hints, local KAC statements, non-ACH AI ratings/framings, Devil's Advocacy, directional links, model provenance, and skill_chain are hidden until reveal.*

**Question:** Is the UNC6201 Dell RecoverPoint zero-day (CVE-2026-22769) and GRIMBOLT campaign a direct tooling evolution of UNC5221 (BRICKSTORM), a distinct PRC-nexus cluster sharing a quartermaster/tooling pipeline, or shared/leaked appliance tooling? · **Scope:** Dell RecoverPoint for VMs / VMware ESXi zero-day espionage attribution · **Timeframe:** 2024-Q2 to 2026-Q1

## Decision Context (So What?)
**Decision at Stake:** Whether to unify UNC6201/GRIMBOLT and UNC5221/BRICKSTORM under one tracking/hunting profile or maintain separate infra and escalation hypotheses. | **Differential:** `high`
- **Consumers:** `detection-engineering`, `incident-response`, `executive-risk`
- **Decision Path A:** If direct UNC5221 tooling evolution holds: consolidate UNC6201 into UNC5221 campaign lineage and retrofit legacy UNC5221 hunt packages and victimology baselines to RecoverPoint.
- **Decision Path B:** If distinct PRC-nexus clusters sharing a tooling pipeline hold: maintain separate cluster tracking and share appliance/hypervisor detections (Ghost NICs, SPA, GRIMBOLT) without assuming UNC5221 C2/infra overlaps.
  *(Decision path order deterministically randomised in blind view.)*

## Evidence & Source Grading (Hypothesis-Neutral)
**Unique Independent Sources:** `1` (from `9` evidence items; single-source concentration: review corroboration gaps)
...

## SAT: Analysis of Competing Hypotheses (ACH) *(workpaper: `workpapers/ASM-2026-002.ach.json`)*

| Hypothesis | Label | Null/Alt? |
| :--- | :--- | :---: |
| `H1` | Direct UNC5221 Tooling Evolution | No |
| `H2` | Distinct PRC-Nexus Cluster Sharing Quartermaster/Tooling Pipeline | No |
| `H3` | Unrelated Opportunistic / Leaked Appliance Tooling | Yes |

> *ACH cell scores and AI reasoning hidden in strict-blind mode so reviewers can score rows unanchored.*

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

<details>
<summary><strong>Preview stakeholder output (<code>render --consumer</code>)</strong></summary>

```markdown
# ASM-2026-002 (v1) — Attribution — [CONSUMER BRIEF]

**Status:** `ai-candidate` | **Tier:** `3` | **Effective PHIA:** Realistic Possibility (≈40% to <50%) (`realistic-possibility`) | **Confidence:** `low` | **Set By:** `ai-unreviewed`
**Created:** `2026-02-20T16:00:00Z`

> **WARNING — UNREVIEWED AI DRAFT:** Pending human verification and sign-off. Do not distribute externally or trigger high-impact actions without analyst review.

## Claim & Grounded Narrative
> UNC6201 represents a direct tooling evolution of UNC5221 (BRICKSTORM) rather than a distinct PRC-nexus cluster sharing a quartermaster pipeline.

**Tests Hypotheses:** Direct UNC5221 Tooling Evolution

Public GTIG/Mandiant reporting links UNC6201 to active CVE-2026-22769 zero-day exploitation on Dell RecoverPoint since mid-2024 [E3], deploying SLAYSTYLE, BRICKSTORM, and native-AOT C# GRIMBOLT [E1, E5, E7] with ESXi Ghost NICs and iptables SPA [E4]. These capabilities closely echo UNC5221's long-dwell BRICKSTORM hypervisor espionage baseline [E2], falsifying unrelated opportunistic reuse (H3=15). Scoring GTIG's provisional cluster split [E6] and omitted infrastructure links [E8] as non-diagnostic leaves direct evolution (H1=0) tied with distinct quartermaster-supplied clustering (H2=0), consistent with documented PRC contractor sharing [E9] and keeping direct evolution at realistic possibility with low confidence on single-vendor GTIG reporting.

**Scope:** Dell RecoverPoint for VMs / VMware ESXi zero-day espionage attribution · **Timeframe:** 2024-Q2 to 2026-Q1 · **Question:** Is the UNC6201 Dell RecoverPoint zero-day (CVE-2026-22769) and GRIMBOLT campaign a direct tooling evolution of UNC5221 (BRICKSTORM), a distinct PRC-nexus cluster sharing a quartermaster/tooling pipeline, or shared/leaked appliance tooling?

## Decision Context (So What?)
**Decision at Stake:** Whether to unify UNC6201/GRIMBOLT and UNC5221/BRICKSTORM under one tracking/hunting profile or maintain separate infra and escalation hypotheses. | **Differential:** `high`
- **Consumers:** `detection-engineering`, `incident-response`, `executive-risk`
- **If Leading Holds:** If direct UNC5221 tooling evolution holds: consolidate UNC6201 into UNC5221 campaign lineage and retrofit legacy UNC5221 hunt packages and victimology baselines to RecoverPoint.
- **If Alternative Holds:** If distinct PRC-nexus clusters sharing a tooling pipeline hold: maintain separate cluster tracking and share appliance/hypervisor detections (Ghost NICs, SPA, GRIMBOLT) without assuming UNC5221 C2/infra overlaps.

## Key Sources & Evidence
**Unique Independent Sources:** `1` (from `9` evidence items; single-source concentration: review corroboration gaps)

| ID | Source | Grade | Summary |
| :--- | :--- | :--- | :--- |
| `E1` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day) | primary · B2 | Starting around September 2025, UNC6201 transitioned from older BRICKSTORM binaries to GRIMBOLT, a C# native-AOT backdoor, on compromised Dell RecoverPoint appliances. |
| `E2` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/brickstorm-espionage-campaign) | primary · B2 | UNC5221 conducted long-dwell (393-day avg) Go-based BRICKSTORM intrusions against VMware vCenter/ESXi and edge appliances using vami-httpd masquerading across legal, SaaS, BPO, and tech verticals. |
| `E3` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#cve-2026-22769) | primary · B2 | UNC6201 actively exploited CVE-2026-22769 (CVSS 10.0 hardcoded-credential flaw in Dell RecoverPoint for VMs) as a zero-day since at least mid-2024 for root appliance access. |
| `E4` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#ghost-nics) | primary · B2 | UNC6201 pivoted stealthily into VMware ESXi via unauthorized hidden virtual network interfaces ('Ghost NICs') and iptables Single Packet Authorization (SPA). |
| `E5` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#malware-families) | primary · B2 | UNC6201 intrusions deployed SLAYSTYLE alongside BRICKSTORM and GRIMBOLT on targeted backup/disaster-recovery appliances. |
| `E6` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#cluster-overlap) | primary · B2 · assertion | GTIG/Mandiant explicitly cited 'notable overlaps' in tradecraft, tooling, and operational focus with UNC5221 while maintaining UNC6201 as a distinct cluster. |
| `E7` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#grimbolt-aot) | primary · B2 | Tooling shifted from Go-based BRICKSTORM to C# native Ahead-of-Time (AOT) compiled GRIMBOLT, suited for resource-constrained appliances and complicating static analysis. |
| `E8` | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day#infrastructure-caveat) | primary · B2 | Public reporting discloses zero shared C2 infrastructure, cryptographic keys, or registrar records directly tying UNC6201 operations to historical UNC5221 infrastructure. |
| `E9` | [www.justice.gov](https://www.justice.gov/opa/pr/justice-department-charges-12-chinese-contract-hackers-and-law-enforcement-officers-global) | corroborated · B2 | U.S. DOJ indictments of Chinese contract hackers document PRC private contractors and enablers supplying shared tooling and operational support across distinct state-aligned clusters. |

## SAT: Quality of Information (`overall_quality: moderate`)
- **Corroboration Gaps:**
  - No independent second-vendor IR or telemetry corroborating UNC6201 RecoverPoint intrusions or GRIMBOLT code lineage.
  - No published C2 domains/IPs, TLS certificates, cryptographic keys, or registrar records linking UNC6201 to UNC5221.
  - No public binary hashes, compiler metadata, or SLAYSTYLE/BRICKSTORM/GRIMBOLT code-sharing metrics.
- **Deception Cautions:**
  - Shared tooling or intentional infrastructure segregation across PRC-nexus operators can mimic either distinct clusters or single-cluster evolution.

## SAT: Key Assumptions Check (KAC)
- **`ASM-2026-002#A1`** (fragility: `high`, status: `unverified`): Overlapping BRICKSTORM/GRIMBOLT and hypervisor tradecraft reflects direct single-cluster evolution rather than shared quartermaster supply across distinct clusters. — *If wrong:* Breaks the H1/H2 tie cleanly in favor of distinct quartermaster-supplied clusters, keeping UNC6201 and UNC5221 infrastructure tracking separate rather than consolidating lineage.
- **`ASM-2026-002#A2`** (fragility: `medium`, status: `unverified`): GTIG/Mandiant's non-publication of shared C2/crypto/registrar pivots reflects genuine cluster separation rather than redaction or operational C2 segregation. — *If wrong:* Eliminates the main qualitative rationale for tracking UNC6201 and UNC5221 as separate operational clusters pending disclosure.
- **`ASM-2026-002#A3`** (fragility: `medium`, status: `unverified`): BRICKSTORM/GRIMBOLT appliance and ESXi Ghost-NIC/SPA tradecraft represents active, repeatable targeting rather than an isolated one-off. — *If wrong:* Reduces downstream urgency for broad ESXi/appliance Ghost-NIC hunting relative to routine patch backlog.

## SAT: Indicators & Signposts
- **`S1`** (`strengthens` → Direct UNC5221 Tooling Evolution): Second independent victim set exhibits GRIMBOLT with C2 infrastructure, TLS fingerprints, or registrar accounts overlapping historical UNC5221 BRICKSTORM ops.
- **`S2`** (`strengthens` → Distinct PRC-Nexus Cluster Sharing Quartermaster/Tooling Pipeline): GRIMBOLT or SLAYSTYLE appears in a separate PRC-nexus cluster with distinct victimology, tasking cadence, and unrelated C2 lineage.
- **`S3`** (`weakens` → Distinct PRC-Nexus Cluster Sharing Quartermaster/Tooling Pipeline): Telemetry shows CVE-2026-22769 exploitation paired with ESXi Ghost NICs and iptables SPA matching UNC5221's legal/SaaS/BPO/tech targeting.
- **`S4`** (`invalidates` → Direct UNC5221 Tooling Evolution): Public disclosure or dark-web listing shows GRIMBOLT or BRICKSTORM source/builder sold to opportunistic or financially motivated actors.

---
*Provenance:* author_type=`ai`, agent_id=`ashlar:cti-assess:v0.1.0`, skill_chain=`quality-of-info`, `ach`, `kac`, `devils-advocacy`, `indicators-signposts`
```

</details>

---

## Start Lightweight, Add Rigor Only When Stakes Demand It

Ashlar uses **progressive rigor** so a solo Tuesday triage doesn't pay Tier 3 governance overhead:

1. **Day 1 — Solo / Daily Triage (Tier 1, e.g., [clickfix-lure-triage.json](examples/clickfix-lure-triage.json)):** Ask a plain-language question in chat. Ashlar skips heavy SATs (`quality-of-info` only), checks single-source exposure, and returns a concise triage brief—zero config required.
2. **Month 2 — Compounding Memory (Tier 2):** Saved assessments build an indexed, searchable local archive (`index.jsonl`) and assumption graph (`blast-radius`) so your AI stops contradicting last month's call and flags downstream work when an old assumption breaks.
3. **Optional / Exploratory Hooks (Tier 3 & Extensibility):** Strict blind review, deterministic ACH matrices, `team_governance` multi-reviewer rules, `export-stix` (STIX 2.1 export), and `outcome_brier` calibration are opt-in hooks showing how the local-first data model can integrate or scale—not a multi-user governance server. For day-to-day CTI feedback, `process_audit` (override rates, blind vs. transparent divergence, and per-model shifts) is useful immediately even when ground truth arrives late or never.

---

## Built to Work Together — Pick Your Entry Point

Ashlar exists because the **combination** matters: agent skills, a deterministic validator, an `L0`/`L1`/`L2` archive, and human audit work together as one loop. Still, you do not have to adopt every piece on day one—enter through whichever slice solves your immediate need:

- **Skills + CLI (lowest friction):** Use `.agents/skills/` + `scripts/cti_assess.py` (`init`, `validate`, `recalc-ach`, `render`) in your coding/chat agent first—ignore the web UI, STIX export, and `team_governance` until you want them.
- **Visual review workbench:** Run `python scripts/cti_assess.py serve --dir examples --open` to inspect, compare, or blind-review drafts locally.
- **Schema & interop evaluation:** Inspect `schema/assessment.schema.json`, `examples/`, and `export-stix`.

---

## What Ashlar Enforces (and What It Doesn't)

Putting LLM prose inside JSON does not magically make an AI smarter—Ashlar is candid about where code helps and where human judgment stays essential:

- **Mechanically enforced by schema & CLI:** deterministic ACH math and tie/close-call checks, zero-weighting of circular (`derived_from`) sources, SHA-256 verification of local source snapshots, hard `collection-gap` halts (probability/confidence stay `null`), strict `--blind` hiding of AI conclusions/scores before review, and append-only chained `audit_hash` review logs (accidental-edit integrity in local files, not multi-user cryptographic tamper-proofing).
- **Still requires human judgment (and real tradeoffs):**
  - **SATs are inspectable audit scaffolds, not debiasing magic:** Heuer's ACH and other SATs do not automatically debias an LLM or model base rates. They expose framing, weights, circularity, ties, and cell scores so a human can spot-check and override them (`UNREVIEWED AI DRAFT` until sign-off).
  - **Throughput vs. independence:** Transparent briefs optimize speed and learning (at the cost of initial anchoring); strict `--blind` review protects independent judgment (at higher cognitive effort). You consciously pick the mode per decision rather than getting both for free.
  - **Isolation boundaries:** In single-chat AI clients without isolated subagents, phase separation is *artefact-locked* (degraded) rather than isolated context execution—and even isolated runs see source URLs, headlines, and model pretraining, so phase-locking provides *auditability and friction against lazy backfilling*, not true cognitive blindness.

---

## Quickstart

### 1. Kick Off an Assessment With Your AI Agent

Open this repository in any `SKILL.md` / `AGENTS.md`-compatible AI client (Antigravity, Claude Code, Codex, Gemini CLI, Cursor, etc.), or copy `.agents/skills/` into your own workspace. Ashlar defaults to **OSINT and user-supplied inputs only**; optionally edit [templates/requirements.md](templates/requirements.md) to declare your consumers, scope, and any configured tools.

Ask a plain-language threat intelligence question (naming `cti-assess` explicitly is optional in AI clients that auto-discover skills or `AGENTS.md`, and useful when forcing invocation):

- **Quick daily triage (Tier 1):** `"Does this vendor ClickFix overview introduce anything novel that changes our current sprint or playbooks? [link or file]"`
- **Threat actor activity:** `"Is APT41 still active? Focus on the last 12 months of public reporting for our IR and detection teams."`
- **Indicator / artefact clustering:** `"Are these indicators and artefacts one threat actor, or multiple ones?"` *(paste IOCs, URLs, or attach local files)*
- **External report or dossier audit:** `"Use cti-assess to audit this vendor blog / enrichment dossier and check for circular reporting: [link or file]"`
- **Multi-question source intake (fan-out):** `"Process this vendor blog against templates/requirements.md and run all relevant assessments from the shared source pack: [link or file]"`
- **On-demand critique:** `"Run Devil's Advocacy on examples/unc6201-grimbolt-attribution.json (ASM-2026-002)."`

**What happens next:**
1. **Quick scoping:** If critical context is missing (e.g., ambiguous artefacts, timeframe, or decision stakes), the agent asks 1-2 brief clarifying questions. Otherwise, it states reasonable inferred defaults and gets started.
2. **Adaptive analysis (or clean halt):** The agent extracts hypothesis-neutral facts, runs only the SATs that fit your question, and computes any ACH scores deterministically via `recalc-ach`. If evidence is missing or non-diagnostic, it halts with `status: "collection-gap"` and lists what is needed instead of guessing.
3. **Saved to `assessments/` by default:** Draft JSON records are saved in `assessments/` along with raw staged inputs/dossiers (`inputs/`, automatically skipped by `validate` and `index`), local snapshots (`snapshots/`), workpapers (`workpapers/`), and the local `index.jsonl`. That folder is just the default; tell your agent to use another directory or pass `--dir <path>` to the CLI. `assessments/` is created on demand and **gitignored by default** so internal or Traffic Light Protocol [TLP]-restricted CTI is not committed accidentally (remove `assessments/` from `.gitignore` if your team uses a private fork as a Git-tracked archive).
4. **Read, learn, and weigh in (Markdown or local HTML UI):** View rendered briefs directly in chat—or run `serve --dir assessments --open` for the interactive local workbench. Ashlar shows the transparent brief by default so you can learn from the AI's reasoning and weigh in lightly; for high-stakes or contested calls, trigger the optional **blind review** (`render --blind` or **Try Blind Review** in `serve`) before signing off (see [docs/methodology.md §4](docs/methodology.md#4-transparent-review--optional-anti-anchoring-blind-mode)).

### 2. Setup, Optional Dependencies, and CLI Quickstart

Requires **Python 3.10+**. JSON workflows run on the pure standard library (`python scripts/cti_assess.py ...`, or `python3` on macOS/Linux). For full JSON Schema Draft 2020-12 validation (`jsonschema`) and the `cti-assess` console command, install editably:

```sh
python -m pip install -e ".[full]"
python -m unittest discover -s tests -q
```

Common commands (use forward slashes across Windows, macOS, and Linux):

```sh
python scripts/cti_assess.py init --tier 2 --out assessments/my-assessment.json
python scripts/cti_assess.py validate examples
python scripts/cti_assess.py validate assessments/my-assessment.json --strict   # Tier 1 relaxes blind-leak/question warnings unless --strict is passed
python scripts/cti_assess.py render examples/clickfix-lure-triage.json --blind
python scripts/cti_assess.py render examples/clickfix-lure-triage.json --consumer
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --blind
python scripts/cti_assess.py render examples/unc6201-grimbolt-attribution.json --consumer
python scripts/cti_assess.py review examples/unc6201-grimbolt-attribution.json --interactive --dry-run
python scripts/cti_assess.py snapshot path/to/raw.md --out assessments/snapshots/ASM-2026-010-E1.md --relative-to assessments
python scripts/cti_assess.py index --dir examples --stats
python scripts/cti_assess.py query --dir examples --fragile-only --active-only --format table
python scripts/cti_assess.py query --dir examples --active-only --open-signposts --format table
python scripts/cti_assess.py query --dir assessments --requirement PIR-03 --format table
python scripts/cti_assess.py query --dir assessments --source <domain-or-grp:name> --format table
python scripts/cti_assess.py project examples/unc6201-grimbolt-attribution.json --level l2 --neutral
python scripts/cti_assess.py blast-radius --target "ASM-2026-002#A3" --dir examples   # #A3 targets assumption A3 on ASM-2026-002
python scripts/cti_assess.py export-stix examples/unc6201-grimbolt-attribution.json
python scripts/cti_assess.py serve --dir examples --open              # local read-only demo workbench (write-enabled on assessments/)
python scripts/cti_assess.py export-html examples --output assessments/ashlar-demo.html
python scripts/cti_assess.py eval examples
python scripts/cti_assess.py calibration --dir tests/fixtures
```

<details>
<summary><strong>Scriptable / non-interactive review flags</strong></summary>

```sh
python scripts/cti_assess.py review examples/unc6201-grimbolt-attribution.json --decision amend --reviewer analyst:you --confidence moderate --rationale "Adjusted confidence after source review" --verified-evidence E6,E8 --reviewed-assumptions A1 --alternative-considered "Direct UNC5221 evolution remains plausible" --unanchored --dry-run
```

</details>

Run `python scripts/cti_assess.py --help` to see all available subcommands (including `init` and lifecycle commands `start-review`, `supersede`, `stamp-provenance`, `resolve`, and `recalc-ach`). On Tier 1 records, `validate` relaxes blind-leak and missing-question warnings unless `--strict` is passed.

---

## How It Works: Three Separate Layers

```mermaid
flowchart TD
    subgraph S1 ["1. Evidence Sources"]
        E["External reports, TIPs, SIEM queries, or local files<br>(plus optional hashed source snapshots)"]
    end

    subgraph S2 ["2. Structured Assessment — Single JSON Record"]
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

- **Core thesis:** Treat an assessment as a **versioned, graph-linked analytical state object** where *hypothesis-neutral evidence*, *question-matched analytical outputs*, *the AI's initial call*, *saved source snapshots*, and *evidence-backed human sign-off* stay distinct and auditable.
- **Evidence Sources** hold links to original reporting, threat intelligence platforms, SIEM queries, or local files, with optional hashed local snapshots so reviewers and agents can inspect original text later without bloating the main JSON.
- **Structured Assessment** is a single JSON record containing decision context, neutral evidence, the AI's draft judgment, only the SATs that fit the question, any unresolved collection gaps, and links to related records or shared assumptions.
- **Human Review & Audit Log** keeps human decisions in an append-only list alongside what was checked—preserving both the AI's original call and the human's final call for audit and Brier calibration without needing a new database.

Ashlar is an **executable tradecraft harness and audit ledger, not an IOC-lookup or enrichment runner**. It sits alongside external collection/enrichment skill packs, MCP servers, and TIPs (OpenCTI, MISP, Vertex Synapse, STIX 2.1, SIEMs) using standard URIs.

---

## Context-Window Optimisation (`L0` / `L1` / `L2`)

Threat intelligence archives grow quickly, and loading full write-ups, large hypothesis matrices, and raw source dumps for every record would quickly exhaust an agent's context window. Ashlar splits data into three tiers so agents scan the compact index first and load heavy detail only when inspecting a specific assessment:

| Tier | Artefact | Typical Size | Purpose |
| :--- | :--- | :---: | :--- |
| **`L0` Hot** | `index.jsonl` | ~110-190 tok / record | Scan the archive cheaply, spot contradictions, and reuse shared assumptions |
| **`L1` Warm** | `<assessment>.json` | ~1.5k-4.5k tok / record | Read the claim, decision context, judgment diff, neutral evidence list, and inline Quality of Information (QoI) / SAT summaries |
| **`L2` Cold** | `workpapers/*.json`, `snapshots/*` | Loaded on demand | Pull full ACH matrices (>8 rows), raw source snapshots (deduplicated via `_hydrated_snapshot_same_as`), and extended notes only when needed |

---

## Agent-Agnostic SAT Skills (`.agents/skills/`)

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
| [AGENTS.md](AGENTS.md) | Thin workspace routing file telling AI agents to trigger `cti-assess`, save drafts to `assessments/` (gitignored via [.gitignore](.gitignore)), scope terse prompts, and present transparent briefs by default (with optional `--blind` review) |
| [docs/tradecraft.md](docs/tradecraft.md) | How Ashlar builds on existing CTI standards (STIX, TIPs, Diamond Model, SATs, PROV, PHIA, ICD 203/206) and what gaps it fills |
| [docs/methodology.md](docs/methodology.md) | Human analyst & governance guide: lifecycle states, blind review, tier-proportional verification, calibration, and UK PHIA scales |
| [docs/schema.md](docs/schema.md) | Field-by-field guide to the JSON format, SAT artefact types, snapshots, and platform URI conventions |
| [docs/ai-execution.md](docs/ai-execution.md) | Agentic execution guide: 4-phase drafting pipeline, SAT routing, corroboration permissions, L0/L1/L2 budgets, ACH maths, and interop |
| [schema/assessment.schema.json](schema/assessment.schema.json) | Formal JSON Schema used to validate every assessment file |
| [scripts/cti_assess.py](scripts/cti_assess.py) | Command-line tool (Python stdlib-first) to validate, snapshot, index, render blind reviews, record decisions, check impact, and track calibration |
| [templates/](templates/) | Starter JSON templates for Tier 1-3 assessments, [templates/README.md](templates/README.md), and an editable [requirements.md](templates/requirements.md) workspace context template |
| [examples/](examples/) | Real-world example assessments (Tier 1-3), saved source snapshots, ACH workpapers, and a walkthrough guide ([worked-example-assessment.md](examples/worked-example-assessment.md)) |
| [tests/](tests/) | Automated test suite and synthetic fixtures verifying schema rules, snapshots, blind rendering, sensitivity maths, and calibration |
| [REFERENCES.md](REFERENCES.md) | Links to primary sources and specifications for every referenced intelligence and data standard |

---

## License

Released under the [MIT No Attribution (MIT-0)](LICENSE) license — free to use, modify, redistribute, and copy into internal or commercial workflows without attribution.
