# Reference & Reading List

Primary sources, official specifications, and practical primers for every existing model and framework referenced in **Ashlar** (paired with [docs/tradecraft.md](docs/tradecraft.md)).

---

## 1. Tradecraft & Estimative Language

### UK PHIA Probability Yardstick
- **What it is:** The UK intelligence community's standard seven-band probability scale mapping qualitative words of estimative probability (*Remote Chance* through *Almost Certain*) to non-continuous percentage ranges.
- **What we use / check:** Exact terms and percentage bands used in Core `judgment.estimative_probability` and the rationale for separating probability from analytic confidence.
- **Reading:**
  - *Explaining Uncertainty in UK Intelligence Assessment* (GOV.UK): https://www.gov.uk/government/publications/explaining-uncertainty-in-uk-intelligence-assessment/explaining-uncertainty-in-uk-intelligence-assessment
  - *Defence Intelligence – communicating probability* (GOV.UK): https://www.gov.uk/government/news/defence-intelligence-communicating-probability

### US ICD 203 & ICD 206
- **What it is:** Office of the Director of National Intelligence directives setting analytic tradecraft standards (`ICD 203`) and mandatory sourcing transparency rules for disseminated analytic products (`ICD 206`).
- **What we use / check:** Separating evidence, assumptions, and judgments; explicitly documenting alternative explanations and analytic confidence (`ICD 203`); and structured source referencing (`ICD 206`).
- **Reading:**
  - ODNI *ICD 203: Analytic Standards* (PDF): https://www.dni.gov/files/documents/ICD/ICD-203.pdf
  - ODNI *ICD 203 Overview*: https://www.dni.gov/index.php/what-we-do/ic-policies/icd-203-analytic-standards
  - ODNI *ICD 206: Sourcing Requirements for Disseminated Analytic Products* (PDF): https://www.dni.gov/files/documents/ICD/ICD-206.pdf

### NATO AJP-2.1 / Admiralty System *(Opt-In Module 1: `source-grading`)*
- **What it is:** Two-axis military/intelligence evaluation code grading **Source Reliability** (`A–F`) independently from **Information Credibility** (`1–6`).
- **What we use / check:** Optional `source_grading.admiralty_grade` inside Module 1, deliberately kept out of Core so solo analysts can start with `simple_grade`.
- **Reading:**
  - Doctrine reference: NATO *AJP-2.1: Allied Joint Doctrine for Intelligence Procedures* (and UK DCDC companion *JDP 2-00: Understanding and Intelligence Support to Joint Operations*).
  - Quick reference overview: https://en.wikipedia.org/wiki/Admiralty_code

### Brier Score (Forecast Calibration)
- **What it is:** A proper scoring rule that measures the accuracy of probabilistic forecasts by taking the mean squared error between predicted probabilities and binary outcomes (`0` or `1`). Lower scores indicate better calibration.
- **What we use / check:** Used in `cti_assess.py calibration` (`outcome_brier`) across resolved `confirmed` (`1`) and `falsified` (`0`) assessments, mapping UK PHIA terms to their band midpoints.
- **Reading:**
  - Glenn W. Brier (1950), *Verification of Forecasts Expressed in Terms of Probability*, *Monthly Weather Review*, 78(1), 1-3: https://doi.org/10.1175/1520-0493(1950)078<0001:VOFEIT>2.0.CO;2

---

## 2. Structured Analytic Techniques & Argumentation

### ACH, Key Assumptions Check, Chronology, Deception & Devil's Advocacy (Heuer & Pherson SATs) *(Opt-In Module 2: `structured-reasoning`)*
- **What it is:** Structured Analytic Techniques for externalising assumptions (`KAC`), separating event time from reporting lag (`Chronologies & Timelines`), evaluating denial/deception (`MOM`, `POP`, `MOSES`, `EVE`), testing competing hypotheses via inconsistency and sensitivity (`ACH`), and red-teaming leading judgments (`Devil's Advocacy`).
- **What we use / check:** `kac`, `chronology`, `deception-check`, `ach` (including `sensitivity` diagnostics and circularity zero-weighting), `devils-advocacy`, and `indicators-signposts`.
- **Reading:**
  - CIA *A Tradecraft Primer: Structured Analytic Techniques for Improving Intelligence Analysis* (free): https://www.cia.gov/resources/csi/books-monographs/a-tradecraft-primer-structured-analytic-techniques-for-improving-intelligence-analysis/
  - Richards J. Heuer, Jr., *Psychology of Intelligence Analysis* (free CIA publication; Chapter 8 covers ACH): https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis/
  - Book reference: Richards J. Heuer, Jr. & Randolph H. Pherson, *Structured Analytic Techniques for Intelligence Analysis* (3rd ed., CQ Press, 2020).

### Diamond Model of Intrusion Analysis *(SAT Skill: `cti-sat-clustering`)*
- **What it is:** Formal intrusion-analysis model relating four core vertices (**Adversary**, **Capability**, **Infrastructure**, **Victim**) across activity threads to evaluate cluster similarity without forcing false mutual exclusivity.
- **What we use / check:** `cluster-diamond` artefacts for merge/split decisions, shared-tooling/quartermaster patterns, and IAB-to-affiliate handoffs.
- **Reading:**
  - Caltagirone, Pendergast & Betz (2013), *The Diamond Model of Intrusion Analysis*: https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf

### Scenario / Foresight Analysis *(SAT Skill: `cti-sat-scenarios`)*
- **What it is:** Structured foresight technique mapping key driving variables into distinct plausible futures (`baseline`, `plausible-alternative`, `wildcard`) paired with preconditions and monitoring signposts.
- **What we use / check:** `scenario-foresight` artefacts for forward-looking threat and exposure questions where ACH is ill-suited.
- **Reading:**
  - Covered in Heuer & Pherson, *Structured Analytic Techniques for Intelligence Analysis* (3rd ed., 2020), Ch. 7 (*Alternative Futures / Scenarios*).

### Toulmin Argument Model *(Conceptual Backing)*
- **What it is:** A practical argument structure decomposing a claim into **Claim**, **Grounds** (evidence), **Warrant** (assumption/logic), **Backing**, **Qualifier**, and **Rebuttal**.
- **What we use / check:** The mental model behind Tier 2 assessments (`claim` + `evidence[]` + `sat_artifacts[]` [`kac`, `ach`] + `estimative_probability` + `devils-advocacy`).
- **Reading:**
  - Concise practical guide: Purdue OWL *Toulmin Argument*: https://owl.purdue.edu/owl/general_writing/academic_writing/historical_perspectives_on_argumentation/toulmin_argument.html
  - Book reference: Stephen Toulmin, *The Uses of Argument* (Cambridge University Press, 1958 / updated ed. 2003).

### Argument Interchange Format (AIF)
- **What it is:** An abstract graph ontology (`I-nodes`, `RA-nodes`, `CA-nodes`, `PA-nodes`) created as a shared interlingua for exchanging formal arguments across software tools.
- **What we use / check:** Referenced as prior art for machine-readable argument graphs; we intentionally keep our Core simpler than AIF so it stays human-readable in plain JSON and rendered Markdown.
- **Reading:**
  - Chesñevar et al. (2006), *Towards an Argument Interchange Format*, *The Knowledge Engineering Review*, 21(4), 293–316: https://doi.org/10.1017/S0269888906001044
  - ARG-tech (University of Dundee): https://www.arg.tech/ and datasets repo: https://github.com/arg-tech/aif-arg-datasets

---

## 3. Data, Provenance & CTI Exchange Standards

### Nanopublications *(Inspiration for 3-Layer Epistemic Split)*
- **What it is:** A minimal publishing pattern that separates a small unit of knowledge into linked **Assertion**, **Provenance**, and **Publication Info** graphs.
- **What we use / check:** The design pattern behind keeping *Assessment* (claim/reasoning), *Provenance* (AI vs. human generation metadata), and *Human Review & Sign-Off* (append-only `reviews[]`) cleanly separated.
- **Reading:**
  - Official portal & guidelines: https://nanopub.net/
  - Foundational paper: Groth, Gibson & Velterop (2010), *The anatomy of a nanopublication*, *Information Services & Use*, 30(1–2), 51–56: https://doi.org/10.3233/ISU-2010-0613

### OASIS STIX 2.1 *(Opt-In Module 4: `interop-stix-prov`)*
- **What it is:** The standard JSON serialisation language for exchanging cyber threat intelligence across platforms and organisations.
- **What we use / check:** Export mappings for `Identity`, `Report`, `Note`, `Opinion`, `Extension Definition`, and the Confidence Scales appendix, and why STIX `Opinion` + `confidence` (0–100) alone are too flat for AI-assisted review.
- **Reading:**
  - Official OASIS STIX 2.1 Standard (HTML): https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
  - OASIS STIX 2.1 Index: https://docs.oasis-open.org/cti/stix/v2.1/

### W3C PROV (PROV-DM) *(Core `provenance` inspiration + Opt-In Module 4)*
- **What it is:** The W3C standard provenance data model defining lineage in terms of `Entity`, `Activity`, and `Agent` (`wasDerivedFrom`, `wasGeneratedBy`, `wasAttributedTo`).
- **What we use / check:** Our Core `provenance` structure (`author_type`, `agent_id`, `prompt_or_workflow_ref`, `input_refs[]`) and formal lineage mapping in Module 4.
- **Reading:**
  - Quick-start: *PROV-Primer*: https://www.w3.org/TR/prov-primer/
  - Suite map: *PROV-Overview*: https://www.w3.org/TR/prov-overview/
  - Formal specification: *PROV-DM: The PROV Data Model*: https://www.w3.org/TR/prov-dm/

### JSON Schema (Draft 2020-12) *(Backs `schema/assessment.schema.json`)*
- **What it is:** The validation language used to formally verify assessment records and enforce invariants (such as requiring `reviews[]` before `endorsed` / `amended`).
- **What we use / check:** Useful if you want to review or extend [schema/assessment.schema.json](schema/assessment.schema.json).
- **Reading:**
  - Practical guide: *Understanding JSON Schema*: https://json-schema.org/understanding-json-schema/
  - Draft 2020-12 specification index: https://json-schema.org/draft/2020-12
