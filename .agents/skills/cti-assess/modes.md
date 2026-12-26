# Ashlar Specialized Modes (`cti-assess/modes.md`)

Read this file before executing **Source Intake / Multi-Question Fan-Out**, **On-Demand Critique**, or **External Dossier Interop**. All core invariants from [`SKILL.md`](SKILL.md) (working directory, neutral Phase 1 evidence, prohibited-URI rule, OPSEC/TLP boundary, anti-fabrication model provenance, untrusted-data guardrail, and Required Verification) still apply. Use `python3` instead of `python` on macOS/Linux.

---

## 1. Source Intake / Multi-Question Fan-Out

Use when given one or more incoming reports, advisories, blogs, or dossiers, or a compound analyst request spanning multiple decisions:

1. **Shared Phase 1 once:**
   - Extract a single locked, hypothesis-neutral `evidence[]` set.
   - Run the Proactive Corroboration Check Gate (when `unique_source_count <= 1` on Tier 2/3, strictly within `templates/requirements.md` §3 OPSEC/TLP guardrails).
   - Capture shared L2 snapshots using **source-keyed filenames** (e.g., `snapshots/src-<YYYY-MM>-<topic>-<publisher>.<ext>` rather than binding filenames to a single `ASM-ID`).
   - Run `cti-sat-quality-of-info` once before Phase 2 starts.

2. **Requirements-driven question decomposition + anti-sprawl guardrail:**
   - Read `templates/requirements.md` (§1 consumers/decision stakes, §2 standing scope, §4 PIRs) and check `<working_dir>/index.jsonl` (or `python scripts/cti_assess.py query --dir <working_dir> --source <substr>` / `--requirement <PIR>`) for existing coverage.
   - Propose a focused candidate slate (typically 1–3 questions).
   - **Split into separate sibling assessments only when** candidates differ on at least one of:
     - (a) `claim.type` or SAT geometry (e.g., `capability`/`attribution` ACH vs. `exposure` containment vs. `campaign-clustering` Diamond vs. `forecast` scenarios),
     - (b) decision-makers, consumers, or `requirement_ids[]`, or
     - (c) materially different PHIA probability/confidence (never average a low-confidence attribution call with a high-confidence IR containment call into one rating).
   - Skip `decision_differential: "none"` items and keep `low`-differential items to Tier 1 (`quality-of-info` only).

3. **Analyst confirmation gate:**
   - When the user gives an open-ended intake prompt (*"Process this report against our requirements"*, *"What questions does this raise?"*) without naming the exact questions, present the concise candidate slate first (Question, `claim.type`, mapped `requirement_ids[]`/`consumers[]`, proposed `tier` & SATs) for quick confirmation/pruning.
   - When the user explicitly asks to fan out all relevant questions or specifies the questions up front, state the slate briefly and execute directly.

4. **Independent Phase 2–3 per question:**
   - Create a distinct `assessment_id` and `<working_dir>/<slug>.json` per approved question (optionally scaffolded with `python scripts/cti_assess.py init --tier <1|2|3> --out <working_dir>/<slug>.json`).
   - Reuse the exact shared `snapshot_ref`/`content_hash`/`captured_at` pointers (never duplicate snapshot files on disk) and relevant locked neutral `evidence[]` items.
   - Map `decision_context.requirement_ids[]`.
   - Run each question's Phase 2 SATs in its own isolated context (parallel subagents when supported, clean sequential checkpoints otherwise).
   - Wire `links[]` (`depends_on` → `ASM-ID#A#`, `refines`, `supported_by`) only for genuine analytical dependencies; never treat a sibling `ai-candidate` conclusion as independent evidence.
   - Run `recalc-ach` (where applicable), `stamp-provenance <file> --auto`, `validate` (or `validate --strict`), and `index --dir <working_dir>`.
   - Present a unified batch summary table (`ID`, `claim.type`, `requirement_ids`, `tier`, `PHIA`, `confidence`, `status`) plus rendered briefs.

---

## 2. On-Demand Critique (Human-Invoked)

Use when auditing or red-teaming an existing `assessment_id`:

1. **Load neutral projection:** Run `python scripts/cti_assess.py project <id> --dir <working_dir> --level l2 --neutral` (never overwrite the source JSON with projected output).
2. **Create a new linked assessment file:** Write a **new** JSON file in `<working_dir>/<slug>.json` (never edit, append to, or overwrite the target assessment file).
3. **Preserve locked evidence:** Copy the target's locked neutral `evidence[]` without inventing new facts.
4. **Execute only the requested SAT skill** (e.g., `cti-sat-devils-advocacy`).
5. **Link back to the target:** Add a link with:
   - `relationship: "challenges"`
   - `target_type: "assessment"`
   - `target_id: "<ASM-ID>"`
6. **Blind visibility:** `render --blind` keeps standalone critiques visible when `sat_artifacts[]` contains only `devils-advocacy`.
7. **Verify:** Run `stamp-provenance <file> --auto`, `validate`, `index --dir <working_dir>`, and `render <file>`.

---

## 3. Ingest External Dossier / Assessment (Interop Mode)

Use when given an output, report, or lookup dossier produced by an external CTI collection/enrichment tool, MCP server, or skill pack:

- **Anti-circularity & provenance rule:**
  - Never treat an upstream AI synthesis report as an independent `evidence[]` item.
  - Record the upstream dossier and workflow in `provenance.input_refs` and `provenance.prompt_or_workflow_ref` (never in `provenance.skill_chain`).
  - Extract only discrete, hypothesis-neutral facts into `evidence[]` with original `source_ref`s.

- **Decompose & Re-Assess (default for Tier 2/3):**
  - Keep upstream AI narratives and conclusions in `<working_dir>/inputs/` (referenced in `provenance.input_refs` and `provenance.prompt_or_workflow_ref`, never attached to `evidence[].snapshot_ref` so `--neutral` L2 hydration never leaks conclusions).
  - Snapshot only raw observable/enrichment outputs into `<working_dir>/snapshots/`.
  - Run Phase 2 SATs on neutral hydrated L2 context (`python scripts/cti_assess.py project <assessment.json> --level l2 --neutral`, adding `--base-dir <working_dir>` for draft checkpoints), and synthesise cleanly in Phase 3.

- **Audit-Wrap (fast path for Tier 1 / pre-completed external assessments):**
  - Populate `evidence[]` with discrete upstream findings (`observation_kind: "osint-report"` or `"enrichment"`, `source_grading.simple_grade: "unverified"`).
  - Record explicit `corroboration_gaps` in a `quality-of-info` artefact (with `modules_enabled: ["source-grading"]`).
  - Quarantine raw numeric/heuristic tool scores in `judgment.ai_signal`.
  - Gate promotion behind `--blind` human review and sign-off.

- **Schema enum mapping hints:**
  - Third-party API/MCP lookups → `observation_kind: "enrichment"`.
  - External verdicts/profiles → `claim.type` (`triage-signal`, `activity-status`, `campaign-clustering`, `attribution`, `capability`, `intent`, `exposure`, `forecast`).
