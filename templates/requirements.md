# Workspace Intelligence Requirements & Context

Optional workspace configuration read by the `cti-assess` agent (not parsed programmatically by `scripts/cti_assess.py`). Edit this file once to tell the agent who your assessments are for, what topics are in scope, and which non-OSINT tools exist in your environment.

- **Optional by default:** If you leave this file unedited or omit it, Ashlar defaults to OSINT and user-supplied inputs only and asks 1-2 clarifying questions when a prompt lacks context.
- **No ongoing upkeep required:** Update it only when your audience, focus areas, or connected tools change. Delete any section you do not need.

---

## 1. Consumers & Decision Stakes (`decision_context`)

Ashlar does not hardcode organisational roles in its schema. List the consumer labels (`decision_context.consumers[]`) and decisions that hinge on your assessments. `cti-assess` uses these to judge `decision_differential` (`high`, `moderate`, `low`, `none`), avoid running heavy SATs when competing hypotheses would not change any action, and (in **Source Intake / Multi-Question Fan-Out** mode) propose 1–3 distinct decision-bearing assessments from a single source pack while skipping `none`-differential sprawl.

Replace the placeholder rows below with your own audience (solo researcher, enterprise team, vendor, CERT, etc.):

| Consumer Label | Decision at Stake | Typical Deliverable (`render` mode) |
| :--- | :--- | :--- |
| `[e.g., self-research / public-blog]` | `[Decide whether evidence supports publishing a write-up or dedicating more reverse-engineering time]` | `render` (full audit brief) |
| `[e.g., detection-engineering]` | `[Prioritise new detections or hunt queries for our core stack]` | `render --consumer` + signposts |
| `[e.g., incident-response]` | `[Adjust containment, scoping, or triage playbooks]` | `render --consumer` |
| `[e.g., executive-risk]` | `[Brief leadership on material risk or vendor/sector exposure]` | `render --consumer` |

---

## 2. Standing Requirements & Scope

List the standing intelligence topics, environments, sectors, or threat areas you care about, plus anything explicitly out of scope. The agent uses this to filter noise and scope terse prompts.

**In Scope (replace with your own):**
1. `[Example: Initial-access, evasion, and privilege-escalation TTPs targeting our core stack (Windows/Azure/edge appliances).]`
2. `[Example: Post-compromise TTPs or extortion trends affecting incident containment and recovery.]`
3. `[Example: Compromises or systemic exposure affecting our sector or critical third-party vendors.]`

**Out of Scope / Low Priority (treat as `decision_differential: "low"` or `"none"` unless explicitly requested):**
- `[Example: General vulnerability news with no exploitation evidence affecting our scope.]`
- `[Example: Broad threat-actor profiles with no clear decision or action attached.]`

---

## 3. Collection Permissions, Configured Sources & OPSEC Guardrails

By default, Ashlar assumes **public OSINT (reports, advisories, blogs) and user-supplied files only**. Edit the toggles below to declare what the agent is allowed to query during Phase 1/2 corroboration and collection.

### External Corroboration Policy (Opt-In)

- [x] Public OSINT / web search for independent corroboration *(already-public topics, CVEs, advisories, and published vendor claims only; uncheck for air-gapped or strict-OPSEC workspaces)*
- [ ] Public malware / reputation lookup services *(e.g., VirusTotal, URLScan, Shodan; public indicators only, never private or TLP-restricted artefacts)*

### Configured Internal / Authenticated Sources & Tooling (Opt-In)

Leave boxes unchecked unless actually available in your workspace. `cti-assess` and SAT skills must **not** emit platform-specific URIs in evidence, collection gaps, pivots, or signposts unless checked below or explicitly provided in the user prompt.

- [ ] STIX 2.1 Repository / TAXII (`stix://`)
- [ ] SIEM / EDR (`siem://`)
- [ ] OpenCTI (`opencti://`)
- [ ] MISP (`misp://`)
- [ ] Vertex Synapse (`synapse://`)
- [ ] Internal TIP / Feeds (`internal://`, `feed://`)
- [ ] External enrichment / MCP / collection skill packs (e.g., reputation, passive DNS, WHOIS, sandbox, or OSINT lookup tools)

### OPSEC & TLP Query Boundary (Hard Guardrail)

- **Never** send internal telemetry, unpublished IOCs, victim/customer identifiers, internal hostnames/IPs, or `TLP:AMBER`, `TLP:AMBER+STRICT`, or `TLP:RED` artefacts to external web searches, public sandboxes, or third-party enrichment APIs when seeking corroboration.
- **External corroboration queries** may use **only** already-public terms (CVE IDs, published vendor claims, public cluster/malware names, public advisories).
- **Private or TLP-restricted indicators** may pivot strictly against configured internal sources listed above or user-supplied artefacts.

---

## 4. Optional: Formal PIRs & Team Governance (Multi-Analyst Teams Only)

Skip or delete this section if you work solo or do not use formal Priority Intelligence Requirements (PIRs) and review SLAs.

### Priority Intelligence Requirements (`decision_context.requirement_ids[]`)

In **Source Intake / Multi-Question Fan-Out** mode, `cti-assess` maps each distinct question derived from an incoming blog, advisory, or source pack to matching PIR IDs below (recorded in `decision_context.requirement_ids[]` and indexed in `index.jsonl` for `python scripts/cti_assess.py query --dir assessments --requirement <PIR>`). Sibling assessments share source-keyed snapshots under `assessments/snapshots/` rather than duplicating files on disk.

| PIR ID | Requirement / Question | Primary Consumers | Default Tier | Review SLA |
| :--- | :--- | :--- | :---: | :--- |
| `PIR-01` | `[Active targeting or zero-day exploitation against core perimeter/cloud stack]` | `detection-engineering`, `incident-response` | `3` | `24h triage / 72h signoff` |
| `PIR-02` | `[Changes in ransomware/extortion TTPs impacting containment and recovery]` | `incident-response`, `executive-risk` | `2` | `5 business days` |
| `PIR-03` | `[Third-party or supply-chain compromises affecting critical vendors]` | `executive-risk`, `incident-response` | `3` | `48h signoff` |

### Review & Clearance Defaults (`team_governance`)

- **Tier 1 (`triage-signal`):** `required_reviewers: 1`, `dissemination_clearance: "team-internal"`, `review_sla: "24h"`.
- **Tier 2 (`standard`):** `required_reviewers: 1`, `dissemination_clearance: "org-wide"`, `review_sla: "5d"`, `blind_audit_sample: true` (at least 20% random blind sampling).
- **Tier 3 / External TLP:** `required_reviewers: 2` (two distinct reviewers via `cti_assess.py review`), `blind_audit_sample: true` (mandatory strict `--blind` review before reveal). Promote `external-tlp-*` clearance only after both reviewers have signed off and zero internal URIs remain.
- **Outcome tracking:** Record downstream actions in `decision_context.consumer_outcome` (e.g., `"Shipped 3 Sigma rules"`) and review periodically alongside `python scripts/cti_assess.py calibration --dir assessments`.
