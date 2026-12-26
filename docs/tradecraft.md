# Tradecraft, Standards, and Analytical Gaps

**Ashlar** builds on established intelligence tradecraft and open data standards rather than reinventing them. It serves as an **open, executable tradecraft harness and reference implementation** that complements existing Threat Intelligence Platforms (OpenCTI, MISP, Vertex Synapse, etc.) for solo and small-team AI-assisted analysis, providing structured analytical reasoning, auditable human-in-the-loop review, and cross-assessment dependency tracking.

> For direct links and official specifications, see [REFERENCES.md](../REFERENCES.md).

---

## 1. How Ashlar Fits With Existing Standards

Each standard and tool below was built to solve a specific slice of intelligence work well, and none is defective for leaving other layers out of scope. Ashlar combines them into a single machine-checkable workflow where AI drafts, source evidence, and human sign-off stay separate and auditable.

| Standard / Tool | Built For | Where Its Scope Stops | How Ashlar Uses / Complements It |
| :--- | :--- | :--- | :--- |
| **UK PHIA Probability Yardstick** | Standardised probability bands separate from confidence | Vocabulary only; not a record schema or review workflow | Adopted directly for `estimative_probability` and `analytic_confidence` inside both `ai_judgment` and `effective_judgment` |
| **US ICD 203 & ICD 206** | Analytic tradecraft standards & sourcing discipline | Written guidance rather than machine-checkable schemas or AI review logs | Encoded as machine-checked rules (source grading, `derived_from`, `deception_risk`, assumptions, alternatives) |
| **NATO AJP-2.1 (Admiralty Code)** | Two-axis source reliability (`A-F`) × credibility (`1-6`) | Source grading only; no hypothesis testing or cross-assessment links | Used directly inside `source_grading` |
| **Heuer & Pherson SATs & Diamond Model** | Falsification, assumptions, scenarios, and intrusion clustering | Standalone methods without AI-vs-human diffs, snapshots, or archive context budgets | Implemented as composable, machine-checkable `sat_artifacts[]`: `quality-of-info`, `ach` (with deterministic `sensitivity`), `cluster-diamond`, `chronology`, `deception-check` (MOM/POP/MOSES/EVE), `scenario-foresight`, `kac`, `devils-advocacy`, and `indicators-signposts` |
| **TIPs (OpenCTI, MISP, Synapse) & STIX 2.1 `Opinion`** | Entity/IOC knowledge graphs, pivoting, and threat feeds | Free-text `Opinion`/`Note` overlays; no blind review gates or assumption blast radius | Ashlar complements TIPs and links to their records via `stix://`, `opencti://`, `misp://`, `synapse://`, `siem://`, and `https://` URIs |
| **W3C PROV & Nanopublications** | Formal lineage (`Entity`, `Activity`, `Agent`) and separating claims from metadata | Domain-agnostic; no CTI SATs, PHIA scales, or blind human review | Supplies Ashlar's `provenance` fields (`model`, `reasoning_effort`, `model_source`, `execution_mode`, `prompt_template_hash`, `skill_chain`, `routing_rationale`) and separates `claim`, `decision_context`, `sat_artifacts[]`, `provenance`, and append-only human review and sign-off (`reviews[]`) |

Together, these pieces let Ashlar provide machine-checkable SAT outputs, separate AI drafts from blind human review and sign-off, preserve hashed local source snapshots (`snapshot_ref` + SHA-256 `content_hash`), track assumption-level impact across assessments, and load context in compact tiers (`L0`/`L1`/`L2`).

> **Scope & empirical limits:** Structured Analytic Techniques such as Heuer's ACH do not automatically debias an LLM or model base rates. Ashlar treats SAT structures as *inspectable audit scaffolds for humans*, so hypothesis framing, circularity, ties, and individual cell scores can be challenged and overridden instead of staying buried inside fluent prose. Likewise, `team_governance`, STIX 2.1 export (`export-stix`), and `outcome_brier` are opt-in/exploratory hooks illustrating how the local-first data model can integrate with external tooling or scale; Ashlar is not a multi-user governance server.

---

## 2. Analytical and Workflow Gaps Ashlar Addresses

Many existing CTI standards cover one slice of intelligence work well (for example, probability terminology, graph storage, or lineage) while leaving recurring gaps when AI agents generate assessments for human teams to review. Rather than aiming at a fixed checklist of problems, Ashlar focuses on the core failure modes below.

### Fitting the Method to the Question and Knowing When to Stop

- **Matching techniques to question structure and stakes:** Traditional workflows often push every question through the same checklist. Ashlar routes work dynamically based on what the question asks and whether the answer changes a consumer action (`decision_context.decision_differential`), using Analysis of Competing Hypotheses (`ach`) for mutually exclusive explanations, Diamond Model clustering (`cluster-diamond`) for overlapping handoffs, scenario analysis (`scenario-foresight`) for forward-looking questions, and lightweight triage when heavy SATs add little value. See [docs/ai-execution.md](ai-execution.md) for the routing rules.
- **Halting on thin evidence instead of forcing a guess:** When available reporting cannot distinguish between competing explanations, AI agents tend to pick the most plausible-sounding narrative anyway. A first-class `collection-gap` status with concrete `collection_gaps[]` and recommended pivots lets an agent stop explicitly and ask for decisive follow-up collection.
- **Keeping evidence neutral before forming conclusions:** Tagging evidence as "supporting" or "contradicting" a claim during collection invites backfilling and confirmation bias. Ashlar captures neutral observations first and completes the relevant SAT steps before synthesising the final claim.
- **Guarding against circular reporting and false precision in ACH:** When blogs or news digests simply repeat an earlier vendor report, counting them separately inflates apparent support for a hypothesis. Ashlar requires zero-weighting (`weight: "zero-circular"`) for reposted or derivative items and runs deterministic `ach.sensitivity` checks (`score_margin`, `close_call`, `pivotal_evidence_refs`) so teams do not mistake a narrow score margin for high certainty.

### Keeping Machine Scores, AI Drafts, and Human Calls Distinct

- **Moving beyond flat review overlays:** Formats like STIX `Opinion` record agreement or disagreement alongside free text, which leaves no structured record of which evidence was actually checked, which matrix cell was changed, or which assumption broke. Ashlar captures structured overrides and verification details in `reviews[]`.
- **Separating raw model scores from intelligence judgments:** Heuristic LLM salience or similarity scores are not probability assessments or confidence ratings. Ashlar quarantines those metrics in `ai_signal` so they are never mixed into PHIA probability bands or analytic confidence.
- **Preserving the AI's original call alongside the human decision:** Overwriting a draft loses the audit trail. Keeping `ai_judgment` next to `effective_judgment` gives teams immediate feedback through process and override audits (`process_audit`) while enabling long-term accuracy tracking via binary outcome Brier scores (`outcome_brier`). See [docs/methodology.md](methodology.md) for details.

### Reducing Anchoring and Rubber-Stamp Reviews

- **Unanchored review first (opt-in / targeted blind mode):** While transparent briefs remain the default for quick review and learning, reading a confident summary before examining the evidence can bias high-stakes reviews toward agreeing with the draft. Ashlar's opt-in strict `--blind` rendering hides conclusions, ACH cell scores/reasoning, pivotal row hints, scenario framings, non-ACH AI ratings/alignments, local KAC statements, Devil's Advocacy, and `skill_chain` (`--light-blind` opts into rapid triage). See [docs/methodology.md §4](methodology.md#4-transparent-review--optional-anti-anchoring-blind-mode) for the full visibility matrix.
- **Verifiable review records instead of checkboxes:** Rather than relying on simple boolean "reviewed" flags, `reviews[].verification` asks reviewers to cite the exact evidence items they spot-checked (`all` shortcut supported), scale depth proportionally by tier (lightweight spot-checks for internal Tier 1 triage; optional `alternative_considered` across all profiles, with a soft warning if omitted on `strict` records; strict enforcement of every `high`-fragility KAC assumption on `endorse` for Tier 3, `decision_differential: "high"`, multi-reviewer quorum, or `external-tlp-*` releases).

### Preserving Technical Detail Without Exhausting Context Windows

- **Tiered fidelity across archive and active work:** Summarising every record aggressively makes archive scans cheap for AI agents, but it strips out technical detail needed for serious analysis. Ashlar separates lightweight index entries (`L0`) and working records (`L1`) from on-demand cold artefacts (`L2`), including full ACH workpapers and locally SHA-256-verified source snapshots (`snapshot_ref`). Agents scan the compact index cheaply and load full source detail on demand only for the assessment in front of them. See [docs/schema.md](schema.md) for the storage layout.

### Connecting Related Assessments and Shared Assumptions

- **Preventing isolated assessments and duplicated assumptions:** Static documents make it hard to notice when multiple assessments lean on the same unverified premise. Ashlar gives key assumptions stable anchors (`ASM-ID#A#`), surfaces fragile assumptions in the `L0` index so new work can link instead of duplicating them, and supports typed cross-assessment `links[]` so `blast-radius` queries can flag downstream assessments when an upstream assumption or source fails.
