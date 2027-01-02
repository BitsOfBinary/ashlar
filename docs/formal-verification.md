# Formal Epistemic Verification (`epistemic` / `.epi`)

Ashlar includes **`epistemic`**, a zero-dependency, domain-agnostic formal verification language and constraint solver (`.epi` files) incubated under `scripts/epistemic/`. It implements the **"Mode B Reasoning Workpaper + Canonical JSON Lifecycle Sync"** model:

- **Assessments stay human-readable JSON.** All finalized records, narratives, SHA-256 snapshot references, human `reviews[]`, and chained `audit_hash` logs remain canonical Ashlar `.json` files.
- **Formal workpapers are plain UTF-8 text.** Optional `workpapers/<ASM-ID>.epi` files let AI agents (and analysts) express the core probability, provenance, temporal, and TLP structure in ~25-40 lines and verify it *before* writing persuasive Phase 3 prose.
- **Standalone-ready kernel.** `scripts/epistemic/` has zero imports from `cti_assess`, `ashlar_web`, or `ashlar_schema`. All CTI vocabulary (UK PHIA bands, NATO Admiralty grades, FIRST TLP 2.0, confidence ceilings) lives declaratively in `scripts/epistemic/preludes/cti.epi`.

---

## 1. What Is (and Is Not) Formally Verified

Deductive theorem provers like Lean prove that conclusions follow in a closed formal universe. Threat intelligence is open-world and abductive, so no formal language can prove that a vendor paragraph *equals* reality or predict adversarial surprise.

What `epistemic` *does* formally verify is **epistemic coherence and tradecraft soundness** relative to declared evidence, lineage, assumptions, and constraints across four pure-stdlib solvers:

| Pillar | Module | Formal Check | Example Error Caught |
| :--- | :--- | :--- | :--- |
| **Credal Probability** | `credal.py` | Exact `fractions.Fraction` two-phase Simplex (with Fréchet-Boole fallback) over partition-pruned truth worlds | Claiming `PHIA.likely` (`[0.55, 0.75]`) for `H1 & A1` when `H1` is bounded by `realistic_possibility` (`[0.40, 0.50)`) |
| **Lineage & Confidence Ceilings** | `lineage.py` | `derived_from` DAG cycle detection, root `source_group` independence reduction, and declarative prelude policies | Treating 8 single-vendor items as independent, marking circular echoes `diagnostic: true`, or citing an `invalidated` assumption |
| **Temporal Interval Alibis** | `temporal.py` | Mixed-precision ISO interval parsing (`YYYY`, `YYYY-QN`, `YYYY-MM`, `YYYY-MM-DD`, ranges) + STN Floyd-Warshall | `reported_at` preceding `event_time`, contradictory `precedes`/`before` chains, or a hypothesis whose `when H1` block is unsatisfiable |
| **Information-Flow Lattice** | `lattice.py` | Transitive partial-order least-upper-bound check over evidence and transitive `use` imports | `TLP.AMBER` evidence or `external_uri: false` internal telemetry flowing into `Clearance.external_tlp_clear` |

---

## 2. Worked Example: `ASM-2026-002` -> `ASM-2026-003`

In `examples/`, `ASM-2026-002` ties `H1` (direct evolution) and `H2` (shared PRC quartermaster) at `0-0` (`realistic-possibility`, `[0.40, 0.50)`), while falsifying `H3` (opportunistic leak, `remote-chance`, `(0.00, 0.05]`). Downstream `ASM-2026-003` recommends broad Ghost-NIC controls at `likely` (`[0.55, 0.75]`).

In `.epi`, the exact logical bridge becomes machine-checked:

```text
import cti

assessment ASM_2026_002 (id: "ASM-2026-002", clearance: Clearance.external_tlp_clear, corroboration_gap_documented: true) {
  source GTIG (group: "gtig-mandiant")
  source DOJ  (group: "us-doj", baseline_only: true)

  evidence E1 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2025-09)
  evidence E2 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2025-09-24)
  evidence E3 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2024-06..2026-02)
  evidence E8 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E9 from DOJ  (grade: Admiralty.B2, tlp: TLP.CLEAR)

  partition Attribution {
    H1_direct_evolution,
    H2_shared_quartermaster,
    H3_opportunistic_leak
  }

  assert prob(H3_opportunistic_leak)   in PHIA.remote_chance
  assert prob(H1_direct_evolution)     in PHIA.realistic_possibility
  assert prob(H2_shared_quartermaster) in PHIA.realistic_possibility

  assumption A3 (prob: PHIA.likely, fragility: Fragility.medium, status: unverified)

  claim Lead_Attribution
    given H1_direct_evolution
    => (prob: PHIA.realistic_possibility, confidence: Confidence.low)
}
```

Downstream `ASM_2026_003` imports `ASM_2026_002`:

```text
import cti
use ASM_2026_002

assessment ASM_2026_003 (id: "ASM-2026-003", clearance: Clearance.team_internal) {
  source GTIG (group: "gtig-mandiant")
  source InternalInventory (group: "internal-baseline", baseline_only: true)

  evidence E1 from GTIG (grade: Admiralty.C3, derived_from: [ASM_2026_002], diagnostic: false)
  evidence E2 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E3 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E4 from InternalInventory (grade: Admiralty.C3, tlp: TLP.AMBER, external_uri: false)

  assumption A1 (prob: PHIA.highly_likely, fragility: Fragility.medium, status: unverified)

  // Partition complementarity proves P(H1 | H2) in [0.95, 1.00), so likely [0.55, 0.75] is feasible.
  // Replacing (H1 | H2) with H1 alone fails with CREDAL_UPPER_BOUND (< 0.50).
  claim Prioritize_GhostNIC_Controls
    given (ASM_2026_002.H1_direct_evolution | ASM_2026_002.H2_shared_quartermaster)
          & ASM_2026_002.A3
          & A1
    => (prob: PHIA.likely, confidence: Confidence.low)
}
```

---

## 3. CLI Usage & Human Authority

### Inside Ashlar

```sh
python scripts/cti_assess.py verify examples                                           # Mode A auto-lowered check
python scripts/cti_assess.py export-epi assessments/my.json --out assessments/workpapers/ASM-2026-010.epi
python scripts/cti_assess.py sync-epi assessments/workpapers/ASM-2026-010.epi --assessment assessments/my.json
python scripts/cti_assess.py validate assessments/my.json                              # auto-verifies attached .epi
```

- **Human override preservation:** When an analyst explicitly amends an assessment (`review --decision amend`, setting `effective_judgment.set_by = "human-overridden"`), `validate` continues checking `ai_judgment` strictly against the attached `.epi` workpaper and emits a non-blocking warning if `effective_judgment` intentionally departs from the AI's formal bounds.
- **Anti-anchoring hygiene:** `provenance.formal_workpaper_ref` is hidden in `--blind`, `--light-blind`, `--consumer`, and `--neutral` L1/L2 projections (and in the matching web workbench views), and hydrated as untrusted inert data in non-neutral L2 projections.
- **Lifecycle safety:** `supersede` clones `<stem>-v<new_ver>.epi` alongside ACH workpapers, and `eval` tracks referenced `.epi` files so they are not flagged as orphans.

### Standalone (`epistemic`)

```sh
python -m epistemic check path/to/model.epi --search-path path/to/dir --format json
```
