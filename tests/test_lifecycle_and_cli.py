#!/usr/bin/env python3
"""Phase 5 regression tests: blast-radius, supersede, review quorum, calibration, query, eval, and CLI."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
EXAMPLES_DIR = BASE_DIR / "examples"
FIXTURES_DIR = BASE_DIR / "tests" / "fixtures"

sys.path.insert(0, str(SCRIPTS_DIR))
import cti_assess  # noqa: E402


class TestLifecycleAndCli(unittest.TestCase):
    def assertNoDomainWarnings(self, warns: list[str], msg: object = None) -> None:
        filtered = (
            warns
            if cti_assess.jsonschema is not None
            else [
                w
                for w in warns
                if "jsonschema is not installed; running partial stdlib fallback validation." not in w
            ]
        )
        self.assertEqual(filtered, [], msg if msg is not None else filtered)

    def test_blast_radius_versioned_supersedes_source_ref_and_tlp_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            for rv in base.get("reviews") or []:
                rv.pop("audit_hash", None)

            v1 = copy.deepcopy(base)
            v1["assessment_id"] = "ASM-BR-1"
            v1["version"] = 1
            v1["status"] = "superseded"
            v1["links"] = []
            cti_assess.save_json(d / "asm1-v1.json", v1)

            v2 = copy.deepcopy(base)
            v2["assessment_id"] = "ASM-BR-1"
            v2["version"] = 2
            v2["status"] = "endorsed"
            v2["links"] = [
                {"relationship": "supersedes", "target_type": "assessment", "target_id": "ASM-BR-1@v1"}
            ]
            cti_assess.save_json(d / "asm1-v2.json", v2)

            dep_unver = copy.deepcopy(base)
            dep_unver["assessment_id"] = "ASM-BR-2"
            dep_unver["version"] = 1
            dep_unver["status"] = "endorsed"
            dep_unver["team_governance"]["dissemination_clearance"] = "external-tlp-green"
            dep_unver["links"] = [
                {"relationship": "depends_on", "target_type": "assessment", "target_id": "ASM-BR-1"}
            ]
            cti_assess.save_json(d / "asm2.json", dep_unver)

            dep_v2_pin = copy.deepcopy(base)
            dep_v2_pin["assessment_id"] = "ASM-BR-3"
            dep_v2_pin["version"] = 1
            dep_v2_pin["status"] = "endorsed"
            dep_v2_pin["evidence"][0]["source_ref"] = "internal://assessments/ASM-BR-1@v2"
            dep_v2_pin["links"] = []
            cti_assess.save_json(d / "asm3.json", dep_v2_pin)

            dep_trans = copy.deepcopy(base)
            dep_trans["assessment_id"] = "ASM-BR-4"
            dep_trans["version"] = 1
            dep_trans["status"] = "endorsed"
            dep_trans["links"] = [
                {"relationship": "depends_on", "target_type": "assessment", "target_id": "ASM-BR-3"}
            ]
            cti_assess.save_json(d / "asm4.json", dep_trans)

            # Querying superseded v1 must NOT self-flag v2 or leak into v2-pinned ASM-BR-3 / ASM-BR-4
            br_v1 = cti_assess.compute_blast_radius(d, "ASM-BR-1@v1")
            self.assertEqual(br_v1["impacted_ids"], [])

            # Querying active v2 matches unversioned ASM-BR-2, evidence source_ref ASM-BR-3, and transitive ASM-BR-4
            br_v2 = cti_assess.compute_blast_radius(d, "ASM-BR-1@v2", flag_needs_review=True)
            self.assertEqual(br_v2["impacted_ids"], ["ASM-BR-2", "ASM-BR-3", "ASM-BR-4"])
            self.assertEqual(br_v2["flagged_needs_review"], ["ASM-BR-2", "ASM-BR-3", "ASM-BR-4"])

            # External-TLP dependent was auto-downgraded to internal-draft
            reloaded = cti_assess.load_record(d / "asm2.json")
            self.assertEqual(reloaded["status"], "needs-review")
            self.assertEqual(reloaded["team_governance"]["dissemination_clearance"], "internal-draft")

    def test_supersede_guards_collection_gap_human_and_workpaper_clone(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copytree(FIXTURES_DIR, d / "fx")
            fx = d / "fx"

            # Same out_path == source path rejected
            p_t3 = fx / "tier3-contested-attribution.json"
            with self.assertRaises(ValueError):
                cti_assess.supersede_record(p_t3, out_path=p_t3, reviewer="lead:a", rationale="bad self")

            # ACH workpaper cloned & stale human_overrides stripped without touching v1 workpaper
            t3 = cti_assess.load_record(p_t3)
            ach = next(a for a in t3["sat_artifacts"] if a["technique"] == "ach")
            old_wp_path = fx / ach["workpaper_ref"]
            cti_assess.recalc_ach_record(
                p_t3,
                override_specs=["E1:H1=I"],
                reviewer="analyst:old",
                reason="old override before supersede",
            )
            v2_path = fx / "t3-v2.json"
            sup, errs, _ = cti_assess.supersede_record(p_t3, out_path=v2_path, reviewer="lead:a", rationale="new cycle")
            self.assertEqual(errs, [], errs)
            self.assertTrue(sup["saved"])
            v2 = cti_assess.load_record(v2_path)
            ach_v2 = next(a for a in v2["sat_artifacts"] if a["technique"] == "ach")
            self.assertNotEqual(ach_v2["workpaper_ref"], ach["workpaper_ref"])
            new_wp_data = cti_assess.load_json(fx / ach_v2["workpaper_ref"])
            self.assertNotIn("human_overrides", new_wp_data["evidence_matrix"][0])
            self.assertIn("human_overrides", cti_assess.load_json(old_wp_path)["evidence_matrix"][0])

            # Collection-gap supersession preserves collection-gap status
            p_gap = fx / "collection-gap-clustering.json"
            gap_v2 = fx / "gap-v2.json"
            _, g_errs, _ = cti_assess.supersede_record(p_gap, out_path=gap_v2, reviewer="lead:a", rationale="new leads")
            self.assertEqual(g_errs, [], g_errs)
            self.assertEqual(cti_assess.load_record(gap_v2)["status"], "collection-gap")

    def test_review_quorum_amend_then_endorse_preserves_amended_and_reject_defer_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p = d / "q.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["status"] = "in-review"
            rec["reviews"] = [
                {
                    "review_id": "REV-005",
                    "reviewer": "analyst:init",
                    "reviewed_at": "2026-12-20T09:00:00Z",
                    "decision": "claim-review",
                    "rationale": "Non-sequential ID test.",
                }
            ]
            rec["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
            rec["modules_enabled"].append("team-governance")
            rec["team_governance"] = {"required_reviewers": 2}
            cti_assess.save_json(p, rec)

            # Reviewer 1 amends -> status remains in-review, review_id is REV-006 (no collision!)
            s1, e1, _ = cti_assess.review_record(
                p,
                decision="amend",
                reviewer="analyst:r1",
                rationale="Lowering confidence due to circularity.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Single-vendor artefact recycling alternative.",
                unanchored=True,
                confidence="low",
            )
            self.assertEqual(e1, [], e1)
            self.assertEqual(s1["review_id"], "REV-006")
            self.assertEqual(s1["status"], "in-review")

            # Reviewer 2 endorses -> MUST stay 'amended' / 'human-overridden'
            s2, e2, _ = cti_assess.review_record(
                p,
                decision="endorse",
                reviewer="lead:r2",
                rationale="Concur with amended call.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Single-vendor artefact recycling alternative.",
                unanchored=True,
            )
            self.assertEqual(e2, [], e2)
            self.assertEqual(s2["status"], "amended")
            self.assertEqual(cti_assess.load_record(p)["judgment"]["effective_judgment"]["set_by"], "human-overridden")

            # Contradictory blind flags rejected
            with self.assertRaises(ValueError):
                cti_assess.review_record(
                    p,
                    decision="defer",
                    reviewer="analyst:x",
                    rationale="Waiting on logs.",
                    unanchored=True,
                    blind_mode="none",
                )

            # Reject forbids edit-only flags
            shutil.copytree(EXAMPLES_DIR / "snapshots", d / "snapshots")
            p2 = d / "r.json"
            r2_data = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "virtualization-hunt-prioritization.json"))
            r2_data.get("provenance", {}).pop("formal_workpaper_ref", None)
            cti_assess.save_json(p2, r2_data)
            with self.assertRaises(ValueError):
                cti_assess.review_record(
                    p2,
                    decision="reject",
                    reviewer="analyst:x",
                    rationale="Bad draft.",
                    phia="low",
                )
            sr, er, _ = cti_assess.review_record(p2, decision="reject", reviewer="analyst:x", rationale="Bad draft.")
            self.assertEqual(er, [], er)
            self.assertEqual(sr["status"], "rejected")

    def test_cli_recalc_ach_review_query_eval_and_interactive_blind_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = Path(td) / "ex"
            shutil.copytree(EXAMPLES_DIR, ex)
            p_ach = ex / "unc6201-grimbolt-attribution.json"

            # recalc-ach CLI
            out_ach = io.StringIO()
            with contextlib.redirect_stdout(out_ach):
                rc_ach = cti_assess.main(["recalc-ach", str(p_ach), "--dry-run"])
            self.assertEqual(rc_ach, 0)
            self.assertIn("leading_hypothesis_id", json.loads(out_ach.getvalue()))

            # review CLI with CSV flags
            p_t1 = ex / "virtualization-hunt-prioritization.json"
            out_rev = io.StringIO()
            with contextlib.redirect_stdout(out_rev):
                rc_rev = cti_assess.main([
                    "review",
                    str(p_t1),
                    "--decision", "endorse",
                    "--reviewer", "analyst:cli",
                    "--rationale", "Confirmed triage priority.",
                    "--verified-evidence", "E1",
                    "--alternative-considered", "Alternative lower-priority baseline hypothesis.",
                    "--unanchored",
                ])
            self.assertEqual(rc_rev, 0)
            self.assertEqual(json.loads(out_rev.getvalue())["status"], "endorsed")

            # query --text does NOT match JSON key names like 'unique_source_count'
            q_key = cti_assess.query_index(ex, text="unique_source_count", refresh=True)
            self.assertEqual(q_key["match_count"], 0)
            with self.assertRaises(ValueError):
                cti_assess.query_index(ex, limit=-1)
            with self.assertRaises(ValueError):
                cti_assess.query_index(ex, status="not-a-status")

            # eval returns exit code 0 on clean examples and 1 on empty dir; detects nested orphans
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cti_assess.main(["eval", str(ex)]), 0)
            empty_dir = Path(td) / "empty"
            empty_dir.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cti_assess.main(["eval", str(empty_dir)]), 1)

            nested_snap = ex / "sub" / "snapshots"
            nested_snap.mkdir(parents=True)
            (nested_snap / "orphan.txt").write_text("unused", encoding="utf-8")
            ev_res = cti_assess.evaluate_assessments(ex)
            self.assertIn("sub/snapshots/orphan.txt", ev_res["orphaned_snapshots"])
            self.assertIn("missing_audit_hash_count", ev_res)

            # interactive_review preserves Stage 1 blind_call when Stage 2 rationale is entered
            p_int = ex / "artex-agentic-foresight.json"
            inputs = iter(["My initial blind call", "E1", "Competing scenario alternative.", "analyst:int", "defer", "Need telemetry", ""])
            with unittest.mock.patch("builtins.input", side_effect=lambda _: next(inputs)):
                with contextlib.redirect_stdout(io.StringIO()):
                    s_int, e_int, _ = cti_assess.interactive_review(p_int, dry_run=True)
            self.assertEqual(e_int, [], e_int)
            self.assertEqual(s_int["status"], "deferred")

    def test_calibration_excludes_rejected_from_shifts_and_collection_gap_from_unresolved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "virtualization-hunt-prioritization.json"))
            rec["status"] = "rejected"
            rec["reviews"] = [
                {
                    "review_id": "REV-001",
                    "reviewer": "analyst:a",
                    "reviewed_at": "2026-12-20T00:00:00Z",
                    "decision": "reject",
                    "rationale": "Rejected draft.",
                }
            ]
            cti_assess.save_json(d / "rej.json", rec)
            cti_assess.save_json(d / "gap.json", cti_assess.load_record(EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"))
            cal = cti_assess.compute_calibration(d)
            self.assertEqual(cal["process_audit"]["decisions"]["rejected"], 1)
            self.assertEqual(cal["process_audit"]["probability_shifts"]["unchanged"], 0)
            self.assertEqual(cal["process_audit"]["confidence_shifts"]["unchanged"], 0)
            self.assertEqual(cal["resolution_breakdown"]["unresolved"], 0)

    def test_tier_proportional_verification_profiles_and_shortcuts(self) -> None:
        templates_dir = BASE_DIR / "templates"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # 1. Tier 1 internal endorse without alternative_considered passes both jsonschema & stdlib
            p_t1 = d / "t1.json"
            shutil.copy2(templates_dir / "tier1-triage-signal.json", p_t1)
            s1, e1, _ = cti_assess.review_record(
                p_t1,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Quick triage spot-check complete.",
                verified_evidence_refs=["all"],
                reviewed_assumption_ids=[],
                alternative_considered=None,
                dry_run=False,
            )
            self.assertEqual(e1, [], e1)
            self.assertEqual(s1["verification_profile"], "lightweight")
            self.assertEqual(s1["verification"]["verified_evidence_refs"], ["E1"])
            self.assertNotIn("alternative_considered", s1["verification"])

            t1_loaded = cti_assess.load_record(p_t1)
            md_full = cti_assess.render_markdown(t1_loaded, p_t1)
            self.assertNotIn(", alt:", md_full)
            saved_js = cti_assess.jsonschema
            try:
                cti_assess.jsonschema = None
                errs_std, _ = cti_assess.validate_record(t1_loaded, p_t1)
                self.assertEqual(errs_std, [], errs_std)
            finally:
                cti_assess.jsonschema = saved_js

            # 2. Tier 1 internal with short alternative_considered (<10 chars) fails
            p_t1_short = d / "t1_short.json"
            shutil.copy2(templates_dir / "tier1-triage-signal.json", p_t1_short)
            _, e_short, _ = cti_assess.review_record(
                p_t1_short,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Short alt check.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=[],
                alternative_considered="short",
                dry_run=True,
            )
            self.assertTrue(any("10-300" in e for e in e_short), e_short)

            # 3. Escalation to 'strict': external-tlp-*, required_reviewers=2, decision_differential='high'
            esc_cases: tuple[tuple[str, str | None, int | None, str | None], ...] = (
                ("external-tlp-green", "external-tlp-green", None, None),
                ("multi-reviewer", None, 2, None),
                ("high-diff", None, None, "high"),
            )
            for label, clr_val, req_val, diff_val in esc_cases:
                p_esc = d / f"t1_{label}.json"
                esc_rec = copy.deepcopy(cti_assess.load_record(templates_dir / "tier1-triage-signal.json"))
                esc_rec["modules_enabled"] = ["structured-reasoning"]
                esc_rec["sat_artifacts"] = [
                    {
                        "artifact_id": "KAC-1",
                        "technique": "kac",
                        "assumptions": [
                            {
                                "id": "A1",
                                "statement": "Vendor advisory reflects real targeting.",
                                "fragility": "high",
                                "status": "unverified",
                                "impact_if_wrong": "False triage priority.",
                            }
                        ],
                    }
                ]
                if req_val is not None:
                    esc_rec["modules_enabled"].append("team-governance")
                    esc_rec["team_governance"] = {"required_reviewers": req_val}
                if diff_val is not None:
                    esc_rec["decision_context"]["decision_differential"] = diff_val
                cti_assess.save_json(p_esc, esc_rec)
                # Omitting alternative_considered warns under strict; missing A1 still fails
                s_esc, e_esc, w_esc = cti_assess.review_record(
                    p_esc,
                    decision="endorse",
                    reviewer="analyst:a",
                    rationale="Trying endorse without alt or A1.",
                    verified_evidence_refs=["E1"],
                    reviewed_assumption_ids=[],
                    alternative_considered=None,
                    clearance=clr_val,
                    dry_run=True,
                )
                self.assertEqual(s_esc["verification_profile"], "strict", label)
                self.assertFalse(any("alternative_considered" in e for e in e_esc), (label, e_esc))
                self.assertTrue(any("alternative_considered" in w for w in w_esc), (label, w_esc))
                self.assertTrue(any("high-fragility" in e and "A1" in e for e in e_esc), (label, e_esc))

                # With A1 reviewed and alternative_considered omitted, strict endorse succeeds with warning
                _, e_esc_ok, w_esc_ok = cti_assess.review_record(
                    p_esc,
                    decision="endorse",
                    reviewer="analyst:a",
                    rationale="Strict endorse with A1 checked and no optional alt.",
                    verified_evidence_refs=["E1"],
                    reviewed_assumption_ids=["A1"],
                    alternative_considered=None,
                    clearance=clr_val,
                    dry_run=True,
                )
                self.assertEqual(e_esc_ok, [], (label, e_esc_ok))
                self.assertTrue(any("alternative_considered" in w for w in w_esc_ok), (label, w_esc_ok))

            # 4. Tier 2 internal (non-high diff) requires alt; missing high-fragility KAC on endorse is warning
            shutil.copytree(EXAMPLES_DIR / "snapshots", d / "snapshots")
            p_t2 = d / "t2.json"
            t2_rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "virtualization-hunt-prioritization.json"))
            t2_rec.get("provenance", {}).pop("formal_workpaper_ref", None)
            t2_rec["decision_context"]["decision_differential"] = "moderate"
            t2_rec["sat_artifacts"] = [
                {
                    "artifact_id": "KAC-1",
                    "technique": "kac",
                    "assumptions": [
                        {
                            "id": "A1",
                            "statement": "Appliance coverage gaps persist.",
                            "fragility": "high",
                            "status": "unverified",
                            "impact_if_wrong": "Misallocated sprint effort.",
                        },
                        {
                            "id": "A2",
                            "statement": "Secondary telemetry remains enabled.",
                            "fragility": "low",
                            "status": "unverified",
                            "impact_if_wrong": "Minor blind spot.",
                        },
                    ],
                }
            ]
            t2_rec["links"] = [
                {
                    "relationship": "depends_on",
                    "target_type": "assumption",
                    "target_id": "ASM-2026-002#A3",
                    "note": "Shared tooling baseline.",
                }
            ]
            cti_assess.save_json(p_t2, t2_rec)

            # Missing alt now succeeds on standard (Tier 2) profile
            s_t2_noalt, e_t2_noalt, _ = cti_assess.review_record(
                p_t2,
                decision="endorse",
                reviewer="analyst:a",
                rationale="No alt supplied.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered=None,
                dry_run=True,
            )
            self.assertEqual(s_t2_noalt["verification_profile"], "standard")
            self.assertEqual(e_t2_noalt, [], e_t2_noalt)
            self.assertNotIn("alternative_considered", s_t2_noalt["verification"])

            # Too-short alt (<10 chars) still fails on standard profile
            _, e_t2_short, _ = cti_assess.review_record(
                p_t2,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Short alt supplied.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="short",
                dry_run=True,
            )
            self.assertTrue(any("alternative_considered" in e for e in e_t2_short), e_t2_short)

            # Omitting high-fragility KAC warns on standard profile (no error)
            _, e_t2_warn, w_t2_warn = cti_assess.review_record(
                p_t2,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Standard Tier 2 endorse omitting A1.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=[],
                alternative_considered="Narrow signature-only focus remains plausible.",
                dry_run=True,
            )
            self.assertEqual(e_t2_warn, [], e_t2_warn)
            self.assertTrue(any("omits high-fragility assumption" in w and "A1" in w for w in w_t2_warn), w_t2_warn)

            # 5. Shortcuts: 'high' and 'all' for assumptions, 'all' for evidence
            s_high, e_high, _ = cti_assess.review_record(
                p_t2,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Using high shortcut.",
                verified_evidence_refs=["all"],
                reviewed_assumption_ids=["high"],
                alternative_considered="Narrow signature-only focus remains plausible.",
                dry_run=True,
            )
            self.assertEqual(e_high, [], e_high)
            self.assertEqual(s_high["verification"]["reviewed_assumption_ids"], ["A1"])
            self.assertEqual(
                s_high["verification"]["verified_evidence_refs"],
                [ev["id"] for ev in t2_rec["evidence"]],
            )

            s_all, e_all, _ = cti_assess.review_record(
                p_t2,
                decision="endorse",
                reviewer="analyst:a",
                rationale="Using all shortcut.",
                verified_evidence_refs=["all"],
                reviewed_assumption_ids=["all"],
                alternative_considered="Narrow signature-only focus remains plausible.",
                dry_run=True,
            )
            self.assertEqual(e_all, [], e_all)
            self.assertEqual(s_all["verification"]["reviewed_assumption_ids"], ["A1", "A2", "ASM-2026-002#A3"])

            # 6. interactive_review on Tier 1 defaults blind_mode to 'light', accepts blank alt, expands 'all'
            p_t1_int = d / "t1_int.json"
            shutil.copy2(templates_dir / "tier1-triage-signal.json", p_t1_int)
            answers = iter(["Looks like low-signal triage.", "all", "", "endorse", "Spot-checked advisory.", ""])
            with unittest.mock.patch("builtins.input", side_effect=lambda _: next(answers)):
                with contextlib.redirect_stdout(io.StringIO()):
                    s_int, e_int, _ = cti_assess.interactive_review(p_t1_int, reviewer="analyst:bob", dry_run=True)
            self.assertEqual(e_int, [], e_int)
            self.assertEqual(s_int["verification_profile"], "lightweight")
            self.assertEqual(s_int["verification"]["blind_mode"], "light")
            self.assertEqual(s_int["verification"]["verified_evidence_refs"], ["E1"])
            self.assertNotIn("alternative_considered", s_int["verification"])

    def test_eval_tracks_single_source_tier23_count(self) -> None:
        ev_res = cti_assess.evaluate_assessments(EXAMPLES_DIR)
        # Counts active Tier 2/3 non-collection-gap single-source assessments (ASM-2026-002, 003, 005)
        self.assertEqual(ev_res["single_source_tier23_count"], 4)
        by_id_ver = {f"{item['assessment_id']}@{item['path']}": item for item in ev_res["items"]}
        self.assertTrue(all("unique_source_count" in item for item in ev_res["items"]))
        self.assertEqual(by_id_ver["ASM-2026-002@unc6201-grimbolt-attribution.json"]["unique_source_count"], 1)
        self.assertEqual(by_id_ver["ASM-2026-003@virtualization-hunt-prioritization.json"]["unique_source_count"], 1)
        self.assertEqual(by_id_ver["ASM-2026-005@artex-agentic-foresight.json"]["unique_source_count"], 1)
        self.assertGreaterEqual(
            by_id_ver["ASM-2026-001@promptlock-circularity-audit-v2.json"]["unique_source_count"], 2
        )

    def test_stamp_provenance_l0_query_supersede_and_calibration_by_model(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p = d / "a1.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            rec["status"] = "ai-candidate"
            rec["reviews"] = []
            rec["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
            rec["judgment"]["calibration"] = {"outcome": None, "resolved_at": None, "resolved_by": None, "resolution_note": None}
            rec["team_governance"]["dissemination_clearance"] = "internal-draft"
            rec["provenance"]["model"] = None
            rec["provenance"]["reasoning_effort"] = None
            rec["provenance"]["model_source"] = None
            rec["provenance"]["execution_mode"] = None
            cti_assess.save_json(p, rec)

            # L0 omits null model provenance fields
            l0_empty = cti_assess.build_l0_entry(rec, p, base_dir=d)
            for k in ("model", "reasoning_effort", "execution_mode"):
                self.assertNotIn(k, l0_empty)

            # No-op stamp fails cleanly
            with unittest.mock.patch.dict(os.environ, {}, clear=True):
                s_noop, e_noop, _ = cti_assess.stamp_provenance_record(p)
            self.assertFalse(s_noop["saved"])
            self.assertTrue(e_noop)

            # Env vars infer model_source='runtime' and normalize xhigh->max
            with unittest.mock.patch.dict(
                os.environ,
                {
                    "ASHLAR_MODEL": "anthropic/claude-opus-4-6",
                    "ASHLAR_REASONING_EFFORT": "xhigh",
                    "ASHLAR_EXECUTION_MODE": "isolated-subagents",
                },
                clear=True,
            ):
                s_env, e_env, w_env = cti_assess.stamp_provenance_record(p)
            self.assertEqual(e_env, [], e_env)
            self.assertTrue(s_env["saved"])
            self.assertEqual(s_env["provenance"]["model"], "anthropic/claude-opus-4-6")
            self.assertEqual(s_env["provenance"]["reasoning_effort"], "max")
            self.assertEqual(s_env["provenance"]["model_source"], "runtime")
            self.assertEqual(s_env["provenance"]["execution_mode"], "isolated-subagents")
            self.assertTrue(any("xhigh" in w and "max" in w for w in w_env), w_env)

            # CLI flags override env vars and infer model_source='user-declared', minimal->low
            with unittest.mock.patch.dict(
                os.environ,
                {"ASHLAR_MODEL": "env-model", "ASHLAR_REASONING_EFFORT": "high"},
                clear=True,
            ):
                s_cli, e_cli, w_cli = cti_assess.stamp_provenance_record(
                    p, model="google/gemini-2.5-pro", reasoning_effort="minimal"
                )
            self.assertEqual(e_cli, [], e_cli)
            self.assertEqual(s_cli["provenance"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(s_cli["provenance"]["reasoning_effort"], "low")
            self.assertEqual(s_cli["provenance"]["model_source"], "user-declared")
            self.assertTrue(any("minimal" in w and "low" in w for w in w_cli), w_cli)

            # L0 includes non-null model provenance with bounded token overhead
            l0_filled = cti_assess.build_l0_entry(cti_assess.load_record(p), p, base_dir=d)
            self.assertEqual(l0_filled["model"], "google/gemini-2.5-pro")
            self.assertEqual(l0_filled["reasoning_effort"], "low")
            self.assertEqual(l0_filled["execution_mode"], "isolated-subagents")
            self.assertLessEqual(l0_filled["approx_tokens"] - l0_empty["approx_tokens"], 35)

            q_mod = cti_assess.query_index(d, model="gemini", reasoning_effort="low", refresh=True)
            self.assertEqual(q_mod["match_count"], 1)
            self.assertEqual(cti_assess.query_index(d, model="opus")["match_count"], 0)
            with self.assertRaises(ValueError):
                cti_assess.query_index(d, reasoning_effort="turbo")

            # supersede clears model provenance by default
            v2_clear = d / "a2-clear.json"
            p_sup_src = d / "src-clear.json"
            shutil.copy2(p, p_sup_src)
            _, se_c, _ = cti_assess.supersede_record(
                p_sup_src, out_path=v2_clear, reviewer="lead:a", rationale="Fresh run"
            )
            self.assertEqual(se_c, [], se_c)
            v2c = cti_assess.load_record(v2_clear)
            for k in ("model", "reasoning_effort", "model_source", "execution_mode"):
                self.assertIsNone(v2c["provenance"][k])

            # supersede honors --keep-model-provenance and explicit overrides
            v2_keep = d / "a2-keep.json"
            p_keep_src = d / "src-keep.json"
            shutil.copy2(p, p_keep_src)
            _, se_k, _ = cti_assess.supersede_record(
                p_keep_src,
                out_path=v2_keep,
                reviewer="lead:a",
                rationale="Same model",
                keep_model_provenance=True,
            )
            self.assertEqual(se_k, [], se_k)
            self.assertEqual(cti_assess.load_record(v2_keep)["provenance"]["model"], "google/gemini-2.5-pro")

            v2_ovr = d / "a2-ovr.json"
            p_ovr_src = d / "src-ovr.json"
            shutil.copy2(p, p_ovr_src)
            _, se_o, _ = cti_assess.supersede_record(
                p_ovr_src,
                out_path=v2_ovr,
                reviewer="lead:a",
                rationale="Upgraded model",
                model="anthropic/claude-opus-4-6",
                reasoning_effort="high",
                execution_mode="api-pipeline",
            )
            self.assertEqual(se_o, [], se_o)
            v2o_prov = cti_assess.load_record(v2_ovr)["provenance"]
            self.assertEqual(v2o_prov["model"], "anthropic/claude-opus-4-6")
            self.assertEqual(v2o_prov["reasoning_effort"], "high")
            self.assertEqual(v2o_prov["execution_mode"], "api-pipeline")
            self.assertEqual(v2o_prov["model_source"], "user-declared")

            # Terminal status blocked without --force, allowed with --force; --clear-model resets fields
            s_term, e_term, _ = cti_assess.stamp_provenance_record(p_sup_src, model="x")
            self.assertFalse(s_term["saved"])
            self.assertTrue(e_term)
            s_clr, e_clr, _ = cti_assess.stamp_provenance_record(p, clear_model=True)
            self.assertEqual(e_clr, [], e_clr)
            self.assertIsNone(s_clr["provenance"]["model"])
            self.assertIsNone(s_clr["provenance"]["reasoning_effort"])
            self.assertIsNone(s_clr["provenance"]["model_source"])

            # Calibration groups by model@effort, model, and unknown
            cal_dir = d / "cal"
            cal_dir.mkdir()
            for idx, (m_val, e_val, outcome) in enumerate(
                [
                    ("frontier-a", "high", "confirmed"),
                    ("small-b", None, "falsified"),
                    (None, None, "confirmed"),
                ],
                start=1,
            ):
                r = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
                r["assessment_id"] = f"ASM-CAL-{idx}"
                r["provenance"]["model"] = m_val
                r["provenance"]["reasoning_effort"] = e_val
                r["judgment"]["calibration"]["outcome"] = outcome
                cti_assess.save_json(cal_dir / f"c{idx}.json", r)
            cal = cti_assess.compute_calibration(cal_dir)
            self.assertIn("frontier-a@high", cal["by_model"])
            self.assertIn("small-b", cal["by_model"])
            self.assertIn("unknown", cal["by_model"])
            self.assertIn("frontier-a@high", cal["process_audit"]["by_model"])
            self.assertEqual(cal["process_audit"]["by_model"]["small-b"]["reviewed"], 1)
            self.assertEqual({it["model_profile"] for it in cal["items"]}, {"frontier-a@high", "small-b", "unknown"})

            # Templates still validate cleanly
            for tp in sorted((BASE_DIR / "templates").glob("*.json")):
                t_rec = cti_assess.load_record(tp)
                t_errs, _ = cti_assess.validate_record(t_rec, tp)
                self.assertEqual(t_errs, [], (tp, t_errs))

    def test_placeholder_helper_l0_model_source_and_batch_stamp(self) -> None:
        self.assertTrue(cti_assess.is_placeholder_model("subagent"))
        self.assertTrue(cti_assess.is_placeholder_model("subagent-r2"))
        self.assertTrue(cti_assess.is_placeholder_model("unknown"))
        self.assertFalse(cti_assess.is_placeholder_model("google/gemini-2.5-pro"))
        self.assertFalse(cti_assess.is_placeholder_model(None))
        self.assertFalse(cti_assess.is_placeholder_model(""))

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            snaps = d / "snapshots"
            snaps.mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", snaps / "ASM-2026-006-E1.json")

            def _make(fname: str, aid: str, model_val: str | None, status: str = "ai-candidate") -> Path:
                r = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
                r["assessment_id"] = aid
                r["status"] = status
                r["provenance"]["model"] = model_val
                r["provenance"]["model_source"] = "runtime" if model_val and model_val != "subagent" else None
                out = d / fname
                cti_assess.save_json(out, r)
                return out

            p_null = _make("a_null.json", "ASM-B-001", None)
            p_ph = _make("b_ph.json", "ASM-B-002", "subagent-r2")
            p_real = _make("c_real.json", "ASM-B-003", "anthropic/claude-opus-4-6")
            p_term = _make("d_term.json", "ASM-B-004", None, status="superseded")

            # L0 includes model_source when set and omits when None
            l0_real = cti_assess.build_l0_entry(cti_assess.load_record(p_real), p_real, base_dir=d)
            l0_null = cti_assess.build_l0_entry(cti_assess.load_record(p_null), p_null, base_dir=d)
            self.assertEqual(l0_real["model_source"], "runtime")
            self.assertNotIn("model_source", l0_null)

            # Batch CLI: --dir --only-missing --include-placeholders updates null + placeholder, skips real + terminal
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cti_assess.main([
                    "stamp-provenance", "--dir", str(d),
                    "--only-missing", "--include-placeholders",
                    "--no-env",
                    "--model", "google/gemini-2.5-pro",
                    "--reasoning-effort", "high",
                    "--execution-mode", "isolated-subagents",
                ])
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            updated_ids = {u["assessment_id"] for u in res["updated"]}
            skipped_ids = {s["assessment_id"] for s in res["skipped"]}
            self.assertEqual(updated_ids, {"ASM-B-001", "ASM-B-002"})
            self.assertEqual(skipped_ids, {"ASM-B-003", "ASM-B-004"})
            self.assertEqual(res["failed"], [])

            self.assertEqual(cti_assess.load_record(p_null)["provenance"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(cti_assess.load_record(p_null)["provenance"]["model_source"], "user-declared")
            self.assertEqual(cti_assess.load_record(p_ph)["provenance"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(cti_assess.load_record(p_real)["provenance"]["model"], "anthropic/claude-opus-4-6")
            self.assertIsNone(cti_assess.load_record(p_term)["provenance"]["model"])

    def test_runtime_model_parsing_auto_detect_and_hook_handler(self) -> None:
        # 1) parse_runtime_model_string normalization
        cases = [
            ("gemini-4-neon-high", ("google/gemini-4-neon", "high")),
            ("gemini-helium-high", ("google/gemini-helium", "high")),
            ("gemini-2.5-pro-xhigh", ("google/gemini-2.5-pro", "max")),
            ("claude-opus-4-6-high", ("anthropic/claude-opus-4-6", "high")),
            ("gpt-5.2-medium", ("openai/gpt-5.2", "medium")),
            ("o3-high", ("openai/o3", "high")),
            ("google/gemini-2.5-pro", ("google/gemini-2.5-pro", None)),
            ("llama3.3", ("llama3.3", None)),
            ("auto", (None, None)),
            ("subagent", (None, None)),
            ("unknown", (None, None)),
            (None, (None, None)),
        ]
        for raw, expected in cases:
            self.assertEqual(cti_assess.parse_runtime_model_string(raw), expected, raw)

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            snaps = d / "snapshots"
            snaps.mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", snaps / "ASM-2026-006-E1.json")

            def _make(fname: str, aid: str, model_val: str | None = None, author_type: str = "ai") -> Path:
                r = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
                r["assessment_id"] = aid
                r["provenance"]["author_type"] = author_type
                r["provenance"]["model"] = model_val
                r["provenance"]["reasoning_effort"] = None
                r["provenance"]["model_source"] = None
                r["provenance"]["execution_mode"] = None
                if author_type == "human":
                    r["status"] = "human-authored"
                    r["judgment"]["ai_judgment"] = None
                    r["judgment"]["effective_judgment"]["set_by"] = "human-authored"
                out = d / fname
                cti_assess.save_json(out, r)
                return out

            p_target = _make("rt-target.json", "ASM-RT-1", None)
            p_ph = _make("rt-placeholder.json", "ASM-RT-2", "subagent")
            p_keep = _make("rt-keep.json", "ASM-RT-3", "anthropic/claude-opus-4-6")
            p_human = _make("rt-human.json", "ASM-RT-4", None, author_type="human")

            # Dual-model transcript (plan model + execution model that wrote rt-target.json)
            tr_single = d / "transcript-single.jsonl"
            tr_single.write_text(
                "\n".join([
                    json.dumps({"step_index": 1, "model": "gemini-4-neon-high", "tool_calls": [{"name": "read_file", "args": {}}]}),
                    json.dumps({"step_index": 2, "model": "gemini-helium-high", "tool_calls": [{"name": "write_file", "args": {"Path": str(p_target)}}]}),
                    json.dumps({"step_index": 3, "model": "gemini-4-neon-high", "tool_calls": []}),
                ]) + "\n",
                encoding="utf-8",
            )
            rt_single = cti_assess.detect_runtime_provenance(p_target, transcript_path=tr_single)
            self.assertEqual(rt_single["model"], "google/gemini-helium")
            self.assertEqual(rt_single["reasoning_effort"], "high")
            self.assertEqual(rt_single["model_source"], "runtime")
            self.assertEqual(rt_single["execution_mode"], "single-context")

            # Transcript with invoke_subagent reports isolated-subagents
            tr_sub = d / "transcript-sub.jsonl"
            tr_sub.write_text(
                "\n".join([
                    json.dumps({"step_index": 1, "model": "gemini-4-neon-high", "tool_calls": [{"name": "invoke_subagent", "args": {}}]}),
                    json.dumps({"step_index": 2, "model": "gemini-helium-high", "tool_calls": [{"name": "write_file", "args": {"Path": str(p_target)}}]}),
                ]) + "\n",
                encoding="utf-8",
            )
            rt_sub = cti_assess.detect_runtime_provenance(p_target, transcript_path=tr_sub)
            self.assertEqual(rt_sub["execution_mode"], "isolated-subagents")

            # --auto stamps unset & placeholder, preserves existing valid model, skips human-authored
            env_clean = {k: v for k, v in os.environ.items() if not k.startswith("ASHLAR_") and not k.startswith("ANTIGRAVITY_")}
            with unittest.mock.patch.dict(os.environ, env_clean, clear=True):
                s_ok, e_ok, _ = cti_assess.stamp_provenance_record(p_target, from_runtime=True, transcript_path=tr_single)
                self.assertEqual(e_ok, [])
                self.assertTrue(s_ok["saved"])
                self.assertEqual(s_ok["provenance"]["model"], "google/gemini-helium")
                self.assertEqual(s_ok["provenance"]["reasoning_effort"], "high")
                self.assertEqual(s_ok["provenance"]["model_source"], "runtime")
                self.assertEqual(s_ok["provenance"]["execution_mode"], "single-context")

                s_ph, e_ph, _ = cti_assess.stamp_provenance_record(p_ph, from_runtime=True, transcript_path=tr_single)
                self.assertEqual(e_ph, [])
                self.assertTrue(s_ph["saved"])
                self.assertEqual(s_ph["provenance"]["model"], "google/gemini-4-neon")

                _, e_keep, _ = cti_assess.stamp_provenance_record(p_keep, from_runtime=True, transcript_path=tr_single)
                self.assertEqual(e_keep, [])
                self.assertEqual(cti_assess.load_record(p_keep)["provenance"]["model"], "anthropic/claude-opus-4-6")
                self.assertEqual(cti_assess.load_record(p_keep)["provenance"]["execution_mode"], "single-context")

                s_hu, e_hu, _ = cti_assess.stamp_provenance_record(p_human, from_runtime=True, transcript_path=tr_single)
                self.assertEqual(e_hu, [])
                self.assertFalse(s_hu["saved"])
                self.assertEqual(s_hu["skipped_reason"], "human-authored assessment")

                # No env and no transcript -> clean exit 0 no-op
                p_noop = _make("rt-noop.json", "ASM-RT-5", None)
                buf_noop = io.StringIO()
                with contextlib.redirect_stdout(buf_noop):
                    rc_noop = cti_assess.main(["stamp-provenance", str(p_noop), "--auto", "--no-env"])
                self.assertEqual(rc_noop, 0)
                self.assertEqual(json.loads(buf_noop.getvalue())["skipped_reason"], "no runtime provenance detected")

            # --from-hook stamps an incomplete ACH draft, ignores protected & non-assessment files
            p_draft = _make("rt-draft.json", "ASM-RT-6", None)
            draft_rec = cti_assess.load_record(p_draft)
            draft_rec["sat_artifacts"] = [{"technique": "ach", "hypotheses": [{"id": "H1", "label": "Only"}]}]
            cti_assess.save_json(p_draft, draft_rec)

            hook_payload = json.dumps({
                "toolCall": {"name": "write_file", "args": {"Path": str(p_draft)}},
                "transcriptPath": str(tr_single),
                "modelName": "auto",
                "cwd": str(d),
            })
            out_buf = io.StringIO()
            with unittest.mock.patch.object(sys, "stdin", io.StringIO(hook_payload)), contextlib.redirect_stdout(out_buf):
                rc_hook = cti_assess.main(["stamp-provenance", "--from-hook"])
            self.assertEqual(rc_hook, 0)
            self.assertEqual(json.loads(out_buf.getvalue()), {})
            self.assertEqual(cti_assess.load_record(p_draft)["provenance"]["model"], "google/gemini-4-neon")
            self.assertEqual(cti_assess.load_record(p_draft)["provenance"]["model_source"], "runtime")

            # Protected example file & non-assessment JSON are untouched
            ex_file = EXAMPLES_DIR / "clickfix-lure-triage.json"
            ex_before = ex_file.read_text(encoding="utf-8")
            other_json = d / "misc.json"
            other_json.write_text('{"hello": "world"}', encoding="utf-8")
            for skip_target in (ex_file, other_json):
                skip_payload = json.dumps({
                    "toolCall": {"name": "write_file", "args": {"Path": str(skip_target)}},
                    "transcriptPath": str(tr_single),
                    "cwd": str(d),
                })
                ob = io.StringIO()
                with unittest.mock.patch.object(sys, "stdin", io.StringIO(skip_payload)), contextlib.redirect_stdout(ob):
                    self.assertEqual(cti_assess.main(["stamp-provenance", "--from-hook"]), 0)
                self.assertEqual(json.loads(ob.getvalue()), {})
            self.assertEqual(ex_file.read_text(encoding="utf-8"), ex_before)
            self.assertEqual(other_json.read_text(encoding="utf-8"), '{"hello": "world"}')

    def test_multi_assessment_shared_sources_pir_query_and_blast_radius(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            snaps = d / "snapshots"
            snaps.mkdir()
            raw_src = d / "inputs" / "vendor-a.md"
            raw_src.parent.mkdir()
            raw_src.write_text(
                "# Vendor A Incident Report\nNeutral factual observation for shared snapshot tests.\n",
                encoding="utf-8",
            )
            snap_out = snaps / "src-2026-12-vendor-a.md"
            snap_meta = cti_assess.create_snapshot(raw_src, snap_out, base_dir=d)
            self.assertEqual(snap_meta["snapshot_ref"], "snapshots/src-2026-12-vendor-a.md")

            base = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            for rv in base.get("reviews") or []:
                rv.pop("audit_hash", None)
            # Use valid non-fragment URLs or fragments on distinct sibling records sharing one snapshot
            m1 = copy.deepcopy(base)
            m1["assessment_id"] = "ASM-MULTI-1"
            m1["tier"] = 3
            m1["claim"]["type"] = "capability"
            m1["decision_context"]["requirement_ids"] = ["PIR-01", "PIR-03"]
            m1["evidence"][0]["source_ref"] = "https://vendor.example/blog/incident#part1"
            m1["evidence"][0]["source_group"] = "vendor-a"
            m1["evidence"][0]["snapshot_ref"] = snap_meta["snapshot_ref"]
            m1["evidence"][0]["content_hash"] = snap_meta["content_hash"]
            m1["evidence"][0]["captured_at"] = "2026-12-10T09:00:00Z"
            m1["provenance"]["input_refs"] = [snap_meta["snapshot_ref"]]
            m1["links"] = []

            m2 = copy.deepcopy(base)
            m2["assessment_id"] = "ASM-MULTI-2"
            m2["tier"] = 2
            m2["claim"]["type"] = "exposure"
            m2["decision_context"]["requirement_ids"] = ["PIR-01"]
            m2["evidence"][0]["source_ref"] = "https://vendor.example/blog/incident#part2"
            m2["evidence"][0]["source_group"] = "vendor-a"
            m2["evidence"][0]["snapshot_ref"] = snap_meta["snapshot_ref"]
            m2["evidence"][0]["content_hash"] = snap_meta["content_hash"]
            m2["evidence"][0]["captured_at"] = "2026-12-10T09:00:00Z"
            m2["provenance"]["input_refs"] = [snap_meta["snapshot_ref"]]
            m2["links"] = []

            other = copy.deepcopy(base)
            other["assessment_id"] = "ASM-OTHER-1"
            other["decision_context"].pop("requirement_ids", None)
            other["evidence"][0]["source_ref"] = "https://other.example/report"
            other["evidence"][0]["source_group"] = "other-vendor"
            other["provenance"]["input_refs"] = ["https://other.example/report"]
            other["links"] = []

            cti_assess.save_json(d / "m1.json", m1)
            cti_assess.save_json(d / "m2.json", m2)
            cti_assess.save_json(d / "other.json", other)

            # L0 projection omits requirement_ids when absent and keeps overhead bounded when present
            l0_other = cti_assess.build_l0_entry(other, d / "other.json", base_dir=d)
            l0_m1 = cti_assess.build_l0_entry(m1, d / "m1.json", base_dir=d)
            m1_no_req = copy.deepcopy(m1)
            m1_no_req["decision_context"].pop("requirement_ids", None)
            l0_m1_no_req = cti_assess.build_l0_entry(m1_no_req, d / "m1.json", base_dir=d)
            self.assertNotIn("requirement_ids", l0_other)
            self.assertEqual(l0_m1["requirement_ids"], ["PIR-01", "PIR-03"])
            self.assertLessEqual(l0_m1["approx_tokens"] - l0_m1_no_req["approx_tokens"], 25)

            # query_index --requirement exact case-insensitive match
            q_p1 = cti_assess.query_index(d, requirement="pir-01", refresh=True)
            self.assertEqual({i["assessment_id"] for i in q_p1["items"]}, {"ASM-MULTI-1", "ASM-MULTI-2"})
            q_p3 = cti_assess.query_index(d, requirement="PIR-03")
            self.assertEqual([i["assessment_id"] for i in q_p3["items"]], ["ASM-MULTI-1"])
            self.assertEqual(cti_assess.query_index(d, requirement="PIR-0")["match_count"], 0)

            # query_index --source matches URL substring, grp:<group>, and shared snapshot_ref
            q_url = cti_assess.query_index(d, source="vendor.example/blog/incident")
            self.assertEqual({i["assessment_id"] for i in q_url["items"]}, {"ASM-MULTI-1", "ASM-MULTI-2"})
            q_grp = cti_assess.query_index(d, source="grp:vendor-a")
            self.assertEqual({i["assessment_id"] for i in q_grp["items"]}, {"ASM-MULTI-1", "ASM-MULTI-2"})
            q_snap = cti_assess.query_index(d, source="snapshots/src-2026-12-vendor-a.md")
            self.assertEqual({i["assessment_id"] for i in q_snap["items"]}, {"ASM-MULTI-1", "ASM-MULTI-2"})
            self.assertEqual(cti_assess.query_index(d, source="nonexistent-vendor")["match_count"], 0)

            # CLI query flags work end-to-end
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = cti_assess.main(
                    ["query", "--dir", str(d), "--requirement", "PIR-03", "--source", "vendor.example"]
                )
            self.assertEqual(rc, 0)
            cli_res = json.loads(out_buf.getvalue())
            self.assertEqual([i["assessment_id"] for i in cli_res["items"]], ["ASM-MULTI-1"])

            # eval validates all 3 records and recognizes shared snapshot with zero orphans
            ev_res = cti_assess.evaluate_assessments(d)
            self.assertEqual(ev_res["valid_count"], 3, ev_res)
            self.assertEqual(ev_res["orphaned_snapshots_count"], 0, ev_res)
            for item in ev_res["items"]:
                self.assertEqual(item["error_count"], 0, item)

            # blast-radius on base URL matches #fragment siblings without hitting ASM-OTHER-1
            br_url = cti_assess.compute_blast_radius(d, "https://vendor.example/blog/incident")
            self.assertEqual(sorted(br_url["impacted_ids"]), ["ASM-MULTI-1", "ASM-MULTI-2"])
            self.assertNotIn("ASM-OTHER-1", br_url["impacted_ids"])

            # blast-radius on shared snapshot atomically flags both active siblings
            br_snap = cti_assess.compute_blast_radius(
                d, "snapshots/src-2026-12-vendor-a.md", flag_needs_review=True
            )
            self.assertEqual(sorted(br_snap["flagged_needs_review"]), ["ASM-MULTI-1", "ASM-MULTI-2"])
            self.assertEqual(cti_assess.load_record(d / "m1.json")["status"], "needs-review")
            self.assertEqual(cti_assess.load_record(d / "m2.json")["status"], "needs-review")
            self.assertEqual(cti_assess.load_record(d / "other.json")["status"], "endorsed")

    def test_init_scaffolds_all_tiers_human_custom_fields_and_overwrite_guards(self) -> None:
        from datetime import datetime, timezone

        utc_year = datetime.now(timezone.utc).year
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Non-assessment and malformed sibling JSON files must be ignored by auto-ID scan.
            (d / "misc.json").write_text('{"hello": "world"}', encoding="utf-8")
            (d / "bad.json").write_text("{not valid json", encoding="utf-8")
            (d / "arr.json").write_text("[1, 2, 3]", encoding="utf-8")
            (d / "other-id.json").write_text(
                json.dumps({"assessment_id": "ASM-2019-999"}), encoding="utf-8"
            )

            expected_defaults = {
                1: ("triage-signal", "low"),
                2: ("campaign-clustering", "moderate"),
                3: ("attribution", "high"),
            }

            seq = 1
            for tier in (1, 2, 3):
                for human in (False, True):
                    out = d / f"tier{tier}-{'human' if human else 'ai'}.json"
                    argv = ["init", "--out", str(out), "--tier", str(tier)]
                    if human:
                        argv.append("--human")
                    stdout_buf = io.StringIO()
                    with contextlib.redirect_stdout(stdout_buf):
                        rc = cti_assess.main(argv)
                    self.assertEqual(rc, 0, f"init failed for {argv}")
                    summary = json.loads(stdout_buf.getvalue())
                    self.assertEqual(summary["path"], str(out))
                    self.assertEqual(summary["assessment_id"], f"ASM-{utc_year}-{seq:03d}")
                    self.assertEqual(summary["tier"], tier)
                    self.assertEqual(summary["status"], "human-authored" if human else "ai-candidate")
                    self.assertTrue(summary["schema_valid"])
                    seq += 1

                    rec = cti_assess.load_record(out)
                    errs, warns = cti_assess.validate_record(rec, out, strict=True)
                    self.assertEqual(errs, [], f"Tier {tier} human={human} errors: {errs}")
                    self.assertNoDomainWarnings(warns, f"Tier {tier} human={human} warnings: {warns}")

                    exp_claim_type, exp_diff = expected_defaults[tier]
                    self.assertEqual(rec["claim"]["type"], exp_claim_type)
                    self.assertEqual(rec["decision_context"]["decision_differential"], exp_diff)
                    self.assertIsNone(rec["updated_at"])
                    self.assertIsNone(rec["provenance"]["model"])
                    self.assertIsNone(rec["provenance"]["reasoning_effort"])
                    self.assertIsNone(rec["provenance"]["model_source"])
                    self.assertIsNone(rec["provenance"]["execution_mode"])
                    if human:
                        self.assertEqual(rec["provenance"]["author_type"], "human")
                        self.assertIsNone(rec["judgment"]["ai_judgment"])
                        self.assertEqual(rec["judgment"]["effective_judgment"]["set_by"], "human-authored")
                    else:
                        self.assertEqual(rec["provenance"]["author_type"], "ai")
                        self.assertIsInstance(rec["judgment"]["ai_judgment"], dict)
                        self.assertEqual(rec["judgment"]["effective_judgment"]["set_by"], "ai-unreviewed")

                    if tier == 3:
                        ach = next(a for a in rec["sat_artifacts"] if a["technique"] == "ach")
                        totals, leading = cti_assess.compute_ach_scores(ach["hypotheses"], ach["evidence_matrix"])
                        sens = cti_assess.compute_ach_sensitivity(ach["hypotheses"], ach["evidence_matrix"])
                        self.assertEqual(ach["leading_hypothesis_id"], leading)
                        self.assertEqual({h["id"]: h["inconsistency_score"] for h in ach["hypotheses"]}, totals)
                        self.assertEqual(ach["sensitivity"], sens)

            # Auto-ID increments past high sequence number in nested parent dir created on demand.
            cti_assess.save_json(d / "nested" / "existing.json", {"assessment_id": f"ASM-{utc_year}-014"})
            nested_out = d / "nested" / "deep" / "next.json"
            self.assertEqual(cti_assess._next_assessment_id(d / "nested"), f"ASM-{utc_year}-015")
            res_auto = cti_assess.init_assessment(nested_out, tier=2)
            self.assertTrue(nested_out.is_file())
            self.assertEqual(res_auto["assessment_id"], f"ASM-{utc_year}-001")

            # Custom overrides + overwrite refusal (function and CLI) + --force success.
            custom_out = d / "custom.json"
            stdout_custom = io.StringIO()
            with contextlib.redirect_stdout(stdout_custom):
                rc_custom = cti_assess.main([
                    "init",
                    "--out", str(custom_out),
                    "--tier", "2",
                    "--id", "ASM-CUSTOM-42",
                    "--claim-type", "exposure",
                    "--title", "Edge appliance exposure check",
                    "--question", "Are exposed edge appliances vulnerable to CVE-2026-0001?",
                    "--scope", "Internet-facing VPN gateways",
                    "--timeframe", "2026-Q4",
                    "--consumers", "vulnerability-management, soc-tier2",
                ])
            self.assertEqual(rc_custom, 0)
            custom_rec = cti_assess.load_record(custom_out)
            self.assertEqual(custom_rec["assessment_id"], "ASM-CUSTOM-42")
            self.assertEqual(custom_rec["claim"]["type"], "exposure")
            self.assertEqual(custom_rec["claim"]["title"], "Edge appliance exposure check")
            self.assertEqual(
                custom_rec["claim"]["question"],
                "Are exposed edge appliances vulnerable to CVE-2026-0001?",
            )
            self.assertEqual(custom_rec["claim"]["scope"], "Internet-facing VPN gateways")
            self.assertEqual(custom_rec["claim"]["timeframe"], "2026-Q4")
            self.assertEqual(
                custom_rec["decision_context"]["consumers"],
                ["vulnerability-management", "soc-tier2"],
            )
            c_errs, c_warns = cti_assess.validate_record(custom_rec, custom_out, strict=True)
            self.assertEqual(c_errs, [])
            self.assertNoDomainWarnings(c_warns)

            with self.assertRaises(FileExistsError):
                cti_assess.init_assessment(custom_out, tier=1)
            stderr_dup = io.StringIO()
            with contextlib.redirect_stderr(stderr_dup):
                rc_dup = cti_assess.main(["init", "--out", str(custom_out), "--tier", "1"])
            self.assertEqual(rc_dup, 1)
            self.assertIn("ERROR:", stderr_dup.getvalue())

            stdout_force = io.StringIO()
            with contextlib.redirect_stdout(stdout_force):
                rc_force = cti_assess.main(["init", "--out", str(custom_out), "--tier", "1", "--force"])
            self.assertEqual(rc_force, 0)
            self.assertEqual(cti_assess.load_record(custom_out)["tier"], 1)

    def test_validate_tier1_relaxed_hygiene_strict_flag_and_error_first_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p_t1 = d / "t1.json"
            cti_assess.init_assessment(p_t1, tier=1)
            t1 = cti_assess.load_record(p_t1)
            t1["claim"].pop("question", None)
            t1["decision_context"]["if_leading_holds"] = "If H1 holds, queue a detection rule check."
            t1["modules_enabled"] = ["structured-reasoning"]
            t1["sat_artifacts"] = [
                {
                    "technique": "indicators-signposts",
                    "signposts": [
                        {
                            "id": "S1",
                            "observable": "Confirms H1 staging domain reuse on edge logs.",
                            "direction": "strengthens",
                            "target_hypothesis_id": None,
                            "status": "planned",
                            "owner": None,
                            "action_if_triggered": "Escalate to detection triage.",
                        }
                    ],
                }
            ]
            cti_assess.save_json(p_t1, t1)

            # Default validate relaxes blind-leak, polarity-leak, and omitted claim.question warnings on low-stakes Tier 1.
            errs, warns = cti_assess.validate_record(t1, p_t1)
            self.assertEqual(errs, [], errs)
            self.assertFalse(any("omits claim.question" in w for w in warns), warns)
            self.assertFalse(any("blind-review leak" in w for w in warns), warns)
            self.assertFalse(any("polarity leak" in w for w in warns), warns)

            # strict=True and CLI --strict restore all three warnings.
            s_errs, s_warns = cti_assess.validate_record(t1, p_t1, strict=True)
            self.assertEqual(s_errs, [], s_errs)
            self.assertTrue(any("omits claim.question" in w for w in s_warns), s_warns)
            self.assertTrue(any("blind-review leak" in w for w in s_warns), s_warns)
            self.assertTrue(any("polarity leak" in w for w in s_warns), s_warns)

            out_def = io.StringIO()
            err_def = io.StringIO()
            with contextlib.redirect_stdout(out_def), contextlib.redirect_stderr(err_def):
                rc_def = cti_assess.main(["validate", str(p_t1)])
            self.assertEqual(rc_def, 0)
            self.assertIn("OK:", out_def.getvalue())
            err_def_lines = [ln for ln in err_def.getvalue().splitlines() if ln.strip()]
            self.assertNoDomainWarnings(err_def_lines, err_def.getvalue())

            err_strict = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_strict):
                rc_strict = cti_assess.main(["validate", "--strict", str(p_t1)])
            self.assertEqual(rc_strict, 0)
            self.assertIn("omits claim.question", err_strict.getvalue())
            self.assertIn("blind-review leak", err_strict.getvalue())
            self.assertIn("polarity leak", err_strict.getvalue())

            # Tier 1 with hard error + analytical warning still fails and prints ERROR: before WARN:.
            t1_bad = copy.deepcopy(t1)
            t1_bad["claim"]["statement"] = "Adversary likely uses this phishing attachment against cloud admins."
            t1_bad["claim"]["narrative"] = "Grounded in missing reference [E99]."
            p_bad = d / "t1-bad.json"
            cti_assess.save_json(p_bad, t1_bad)

            err_bad = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_bad):
                rc_bad = cti_assess.main(["validate", str(p_bad)])
            self.assertEqual(rc_bad, 1)
            lines = [ln for ln in err_bad.getvalue().splitlines() if ln.strip()]
            self.assertTrue(any(ln.startswith("ERROR:") and "[E99]" in ln for ln in lines), lines)
            self.assertTrue(any(ln.startswith("WARN:") and "modal hedging" in ln for ln in lines), lines)
            first_warn_idx = next(i for i, ln in enumerate(lines) if ln.startswith("WARN:"))
            last_err_idx = max(i for i, ln in enumerate(lines) if ln.startswith("ERROR:"))
            self.assertLess(last_err_idx, first_warn_idx, lines)

            # Tier 2 still enforces all three warnings under default validate.
            t2 = copy.deepcopy(t1)
            t2["tier"] = 2
            t2["decision_context"]["decision_differential"] = "moderate"
            _, t2_warns = cti_assess.validate_record(t2, d / "t2.json")
            self.assertTrue(any("omits claim.question" in w for w in t2_warns), t2_warns)
            self.assertTrue(any("blind-review leak" in w for w in t2_warns), t2_warns)
            self.assertTrue(any("polarity leak" in w for w in t2_warns), t2_warns)

            # Escalated Tier 1 (blind_audit_sample, required_reviewers > 1, external-tlp-*) still enforces them.
            for tg_patch in (
                {"blind_audit_sample": True},
                {"required_reviewers": 2},
                {"dissemination_clearance": "external-tlp-amber"},
            ):
                esc = copy.deepcopy(t1)
                esc["modules_enabled"] = ["structured-reasoning", "team-governance"]
                esc["team_governance"] = tg_patch
                _, esc_warns = cti_assess.validate_record(esc, d / "esc.json")
                self.assertTrue(any("omits claim.question" in w for w in esc_warns), f"{tg_patch}: {esc_warns}")
                self.assertTrue(any("blind-review leak" in w for w in esc_warns), f"{tg_patch}: {esc_warns}")
                self.assertTrue(any("polarity leak" in w for w in esc_warns), f"{tg_patch}: {esc_warns}")

    def test_claim_tested_hypothesis_ids_validation_and_tie_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p_t3 = d / "t3.json"
            cti_assess.init_assessment(p_t3, tier=3)
            t3 = cti_assess.load_record(p_t3)
            ach = next(a for a in t3["sat_artifacts"] if a["technique"] == "ach")
            self.assertEqual(t3["claim"].get("tested_hypothesis_ids"), [ach["leading_hypothesis_id"]])
            errs, warns = cti_assess.validate_record(t3, p_t3, strict=True)
            self.assertEqual(errs, [], errs)
            self.assertNoDomainWarnings(warns, warns)

            # Valid single and disjunctive IDs pass with 0 errors.
            single = copy.deepcopy(t3)
            single["claim"]["tested_hypothesis_ids"] = ["H1"]
            s_errs, _ = cti_assess.validate_record(single, p_t3)
            self.assertEqual(s_errs, [], s_errs)

            disj = copy.deepcopy(t3)
            disj["claim"]["tested_hypothesis_ids"] = ["H1", "H2"]
            d_errs, _ = cti_assess.validate_record(disj, p_t3)
            self.assertEqual(d_errs, [], d_errs)

            # Unknown ID triggers hard error.
            bad_unknown = copy.deepcopy(t3)
            bad_unknown["claim"]["tested_hypothesis_ids"] = ["H99"]
            u_errs, _ = cti_assess.validate_record(bad_unknown, p_t3)
            self.assertTrue(any("H99" in e and "unknown" in e for e in u_errs), u_errs)

            # Duplicate ID triggers hard error (both full validator and stdlib fallback).
            bad_dup = copy.deepcopy(t3)
            bad_dup["claim"]["tested_hypothesis_ids"] = ["H1", "H1"]
            dup_errs, _ = cti_assess.validate_record(bad_dup, p_t3)
            self.assertTrue(any("Duplicate ID 'H1'" in e for e in dup_errs), dup_errs)
            stdlib_errs = cti_assess._stdlib_schema_check(bad_dup, p_t3)
            self.assertTrue(any("duplicate" in e.lower() for e in stdlib_errs), stdlib_errs)

            # Exact 0-margin tie: single tied ID rated >= likely warns; disjunctive union does not.
            tied = copy.deepcopy(t3)
            tied_ach = next(a for a in tied["sat_artifacts"] if a["technique"] == "ach")
            tied_ach["evidence_matrix"] = [
                {
                    "evidence_ref": "E1",
                    "weight": "high",
                    "independence_group": "vendor-1",
                    "scores": {"H1": "C", "H2": "C", "H3": "I"},
                    "ai_reasoning": "Supports H1 and H2 equally while contradicting H3.",
                },
                {
                    "evidence_ref": "E2",
                    "weight": "medium",
                    "independence_group": "vendor-2",
                    "scores": {"H1": "C", "H2": "C", "H3": "II"},
                    "ai_reasoning": "Independent evidence aligns equally with H1 and H2.",
                },
            ]
            totals, lead_id = cti_assess.compute_ach_scores(tied_ach["hypotheses"], tied_ach["evidence_matrix"])
            for h in tied_ach["hypotheses"]:
                h["inconsistency_score"] = totals[h["id"]]
            tied_ach["leading_hypothesis_id"] = lead_id
            tied_ach["sensitivity"] = cti_assess.compute_ach_sensitivity(
                tied_ach["hypotheses"], tied_ach["evidence_matrix"]
            )
            self.assertEqual(tied_ach["sensitivity"]["score_margin"], 0)
            self.assertEqual(tied_ach["sensitivity"]["tied_leading_hypothesis_ids"], ["H1", "H2"])

            tied["judgment"]["ai_judgment"]["estimative_probability"] = "likely"
            tied["judgment"]["effective_judgment"]["estimative_probability"] = "likely"

            tied_single = copy.deepcopy(tied)
            tied_single["claim"]["tested_hypothesis_ids"] = ["H1"]
            ts_errs, ts_warns = cti_assess.validate_record(tied_single, p_t3)
            self.assertEqual(ts_errs, [], ts_errs)
            self.assertTrue(
                any("strict subset" in w and "exact-tie" in w for w in ts_warns),
                ts_warns,
            )

            tied_union = copy.deepcopy(tied)
            tied_union["claim"]["tested_hypothesis_ids"] = ["H1", "H2"]
            tu_errs, tu_warns = cti_assess.validate_record(tied_union, p_t3)
            self.assertEqual(tu_errs, [], tu_errs)
            self.assertFalse(
                any("strict subset" in w and "exact-tie" in w for w in tu_warns),
                tu_warns,
            )

    def test_query_open_signposts_and_table_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")

            def _make_rec(aid: str, statuses: list[str | None] | None) -> dict:
                rec = copy.deepcopy(base)
                rec["assessment_id"] = aid
                if statuses is None:
                    rec["sat_artifacts"] = [
                        a for a in (rec.get("sat_artifacts") or []) if a.get("technique") != "indicators-signposts"
                    ]
                else:
                    sps = []
                    for i, st in enumerate(statuses, 1):
                        sp = {
                            "id": f"S{i}",
                            "observable": f"Observable {i} for {aid}",
                            "direction": "strengthens",
                        }
                        if st is not None:
                            sp["status"] = st
                        sps.append(sp)
                    rec["sat_artifacts"] = [
                        {"technique": "indicators-signposts", "signposts": sps}
                    ]
                return rec

            cti_assess.save_json(d / "open.json", _make_rec("ASM-OPEN-1", ["planned", "watching", None, "triggered", "expired"]))
            cti_assess.save_json(d / "closed.json", _make_rec("ASM-CLOSED-1", ["triggered", "expired"]))
            cti_assess.save_json(d / "none.json", _make_rec("ASM-NONE-1", None))

            # Build index.jsonl and verify L0 schema does NOT gain open_signposts key.
            with contextlib.redirect_stdout(io.StringIO()):
                rc_idx = cti_assess.main(["index", "--dir", str(d)])
            self.assertEqual(rc_idx, 0)
            idx_lines = [json.loads(ln) for ln in (d / "index.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(idx_lines), 3)
            for entry in idx_lines:
                self.assertNotIn("open_signposts", entry)

            res = cti_assess.query_index(d, open_signposts=True)
            self.assertEqual(res["match_count"], 1)
            self.assertEqual(res["items"][0]["assessment_id"], "ASM-OPEN-1")
            self.assertEqual(res["items"][0]["open_signposts"], 3)

            # Verify --format table shows Open SP column only with --open-signposts.
            out_sp = io.StringIO()
            with contextlib.redirect_stdout(out_sp):
                rc_sp = cti_assess.main(["query", "--dir", str(d), "--open-signposts", "--format", "table"])
            self.assertEqual(rc_sp, 0)
            table_sp = out_sp.getvalue()
            self.assertIn("Open SP", table_sp)
            self.assertIn("ASM-OPEN-1", table_sp)
            self.assertIn(" 3\n", table_sp)
            self.assertNotIn("ASM-CLOSED-1", table_sp)
            self.assertNotIn("ASM-NONE-1", table_sp)

            out_plain = io.StringIO()
            with contextlib.redirect_stdout(out_plain):
                rc_plain = cti_assess.main(["query", "--dir", str(d), "--format", "table"])
            self.assertEqual(rc_plain, 0)
            self.assertNotIn("Open SP", out_plain.getvalue())

    def test_evidence_nature_schema_stdlib_and_rendering(self) -> None:
        base = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        dummy_path = FIXTURES_DIR / "worked-example-assessment.json"

        # Valid values: observable, assertion, null (both full validator and stdlib fallback).
        for nature in ("observable", "assertion", None):
            rec = copy.deepcopy(base)
            rec["evidence"][0]["evidence_nature"] = nature
            errs, _ = cti_assess.validate_record(rec, dummy_path)
            self.assertEqual(errs, [], f"nature={nature!r}: {errs}")
            stdlib_errs = cti_assess._stdlib_schema_check(rec, dummy_path)
            self.assertEqual(stdlib_errs, [], f"nature={nature!r}: {stdlib_errs}")

        # Invalid value rejected by both full schema and stdlib fallback.
        bad = copy.deepcopy(base)
        bad["evidence"][0]["evidence_nature"] = "inference"
        bad_errs, _ = cti_assess.validate_record(bad, dummy_path)
        self.assertTrue(any("evidence_nature" in e or "inference" in e for e in bad_errs), bad_errs)
        bad_stdlib = cti_assess._stdlib_schema_check(bad, dummy_path)
        self.assertTrue(any("evidence_nature" in e for e in bad_stdlib), bad_stdlib)

        # Rendering across full, blind, and consumer briefs.
        ren = copy.deepcopy(base)
        ren["evidence"][0]["evidence_nature"] = "assertion"  # E1: osint-report
        ren["evidence"][1]["evidence_nature"] = "observable"  # E2: osint-report
        ren["evidence"][2].pop("observation_kind", None)
        ren["evidence"][2]["evidence_nature"] = "assertion"  # E3: no observation_kind

        for blind in (False, True):
            md = cti_assess.render_markdown(ren, dummy_path, blind=blind)
            self.assertIn("| `E1` | `osint-report` · assertion |", md)
            self.assertIn("| `E2` | `osint-report` · observable |", md)
            self.assertIn("| `E3` | assertion |", md)

        consumer_md = cti_assess.render_markdown(ren, dummy_path, consumer=True)
        e1_line = next(ln for ln in consumer_md.splitlines() if ln.startswith("| `E1` |"))
        e2_line = next(ln for ln in consumer_md.splitlines() if ln.startswith("| `E2` |"))
        self.assertIn("assertion", e1_line)
        self.assertNotIn("observable", e2_line)

    def test_first_party_evidence_validation_and_rendering(self) -> None:
        base = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        dummy_path = FIXTURES_DIR / "worked-example-assessment.json"

        # Helper unit checks: explicit flag, siem:// auto-detect, and exclusions.
        self.assertTrue(cti_assess._is_first_party_evidence({"source_ref": "internal://ir/case-1", "first_party": True}))
        self.assertFalse(cti_assess._is_first_party_evidence({"source_ref": "internal://ir/case-1", "first_party": False}))
        self.assertTrue(cti_assess._is_first_party_evidence({"source_ref": "siem://splunk/query-1", "observation_kind": "telemetry"}))
        self.assertTrue(cti_assess._is_first_party_evidence({"source_ref": "SIEM://elastic/idx-1", "observation_kind": "artifact"}))
        self.assertFalse(cti_assess._is_first_party_evidence({"source_ref": "siem://splunk/query-1", "observation_kind": "osint-report"}))
        self.assertFalse(cti_assess._is_first_party_evidence({"source_ref": "siem://splunk/query-1", "observation_kind": "baseline-context", "first_party": True}))
        self.assertFalse(cti_assess._is_first_party_evidence({"source_ref": "internal://assessments/ASM-2026-009", "observation_kind": "telemetry", "first_party": True}))

        # Schema & stdlib bool type validation.
        bad_bool = copy.deepcopy(base)
        bad_bool["evidence"][0]["first_party"] = "yes"
        bad_errs, _ = cti_assess.validate_record(bad_bool, dummy_path)
        self.assertTrue(any("first_party" in e for e in bad_errs), bad_errs)
        bad_stdlib = cti_assess._stdlib_schema_check(bad_bool, dummy_path)
        self.assertTrue(any("first_party" in e for e in bad_stdlib), bad_stdlib)

        good_bool = copy.deepcopy(base)
        good_bool["evidence"][0]["first_party"] = False
        good_bool["evidence"][3]["first_party"] = True
        self.assertEqual(cti_assess.validate_record(good_bool, dummy_path)[0], [])
        self.assertEqual(cti_assess._stdlib_schema_check(good_bool, dummy_path), [])

        def _make_single_source_fp(
            *,
            claim_type: str,
            conf: str,
            verified: bool,
            source_ref: str = "siem://splunk/edr-hunt-1",
            observation_kind: str = "telemetry",
            first_party: bool | None = None,
            simple_grade: str = "primary",
        ) -> dict:
            rec = copy.deepcopy(base)
            rec["status"] = "ai-candidate"
            rec["reviews"] = []
            rec["sat_artifacts"] = []
            rec["claim"]["type"] = claim_type
            rec["claim"]["narrative"] = "Internal telemetry confirms host check result [E1]."
            ev: dict = {
                "id": "E1",
                "source_ref": source_ref,
                "observation_kind": observation_kind,
                "summary": "Direct internal sensor observation for target host scope.",
                "verified_by_human": verified,
                "source_grading": {"simple_grade": simple_grade},
            }
            if first_party is not None:
                ev["first_party"] = first_party
            rec["evidence"] = [ev]
            rec["judgment"]["ai_judgment"]["analytic_confidence"] = conf
            rec["judgment"]["effective_judgment"]["analytic_confidence"] = conf
            rec["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
            return rec

        # Single-source first-party telemetry allows moderate confidence without QoI corroboration_gaps.
        mod_fp = _make_single_source_fp(claim_type="exposure", conf="moderate", verified=False)
        errs, warns = cti_assess.validate_record(mod_fp, dummy_path)
        self.assertEqual(errs, [], errs)
        self.assertFalse(any("single-source concentration" in w.lower() for w in warns), warns)

        # Unverified simple_grade does NOT count as authoritative first-party.
        mod_unver_grade = _make_single_source_fp(
            claim_type="exposure", conf="moderate", verified=True, simple_grade="unverified"
        )
        _, warns_ug = cti_assess.validate_record(mod_unver_grade, dummy_path)
        self.assertTrue(any("corroboration_gaps" in w for w in warns_ug), warns_ug)

        # Verified first-party telemetry allows high confidence on exposure, activity-status, capability.
        for allowed_type in ("exposure", "activity-status", "capability"):
            high_ok = _make_single_source_fp(claim_type=allowed_type, conf="high", verified=True)
            h_errs, h_warns = cti_assess.validate_record(high_ok, dummy_path)
            self.assertEqual(h_errs, [], f"{allowed_type}: {h_errs}")
            self.assertFalse(
                any("single-source concentration" in w.lower() for w in h_warns),
                f"{allowed_type}: {h_warns}",
            )

        # Verified first-party telemetry STILL warns at high confidence on attribution, intent, forecast.
        for blocked_type in ("attribution", "intent", "forecast"):
            high_warn = _make_single_source_fp(claim_type=blocked_type, conf="high", verified=True)
            _, hw_warns = cti_assess.validate_record(high_warn, dummy_path)
            self.assertTrue(
                any("single-source concentration" in w.lower() and "high" in w for w in hw_warns),
                f"{blocked_type}: {hw_warns}",
            )

        # Unverified first-party telemetry STILL warns at high confidence even on exposure.
        high_unver = _make_single_source_fp(claim_type="exposure", conf="high", verified=False)
        _, hu_warns = cti_assess.validate_record(high_unver, dummy_path)
        self.assertTrue(
            any("single-source concentration" in w.lower() and "high" in w for w in hu_warns),
            hu_warns,
        )

        # Explicit first_party badge renders in full, blind, and consumer tables.
        ren = copy.deepcopy(base)
        ren["evidence"][3]["first_party"] = True  # E4
        for blind in (False, True):
            md = cti_assess.render_markdown(ren, dummy_path, blind=blind)
            e1_line = next(ln for ln in md.splitlines() if ln.startswith("| `E1` |"))
            e4_line = next(ln for ln in md.splitlines() if ln.startswith("| `E4` |"))
            self.assertNotIn("1st-party", e1_line)
            self.assertIn("1st-party", e4_line)

        consumer_md = cti_assess.render_markdown(ren, dummy_path, consumer=True)
        ce1_line = next(ln for ln in consumer_md.splitlines() if ln.startswith("| `E1` |"))
        ce4_line = next(ln for ln in consumer_md.splitlines() if ln.startswith("| `E4` |"))
        self.assertNotIn("1st-party", ce1_line)
        self.assertIn("1st-party", ce4_line)


if __name__ == "__main__":
    unittest.main()
