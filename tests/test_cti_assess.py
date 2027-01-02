#!/usr/bin/env python3
"""Unit tests for Ashlar (v0.1.0) and cti_assess.py."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
EXAMPLES_DIR = BASE_DIR / "examples"
FIXTURES_DIR = BASE_DIR / "tests" / "fixtures"
TEMPLATES_DIR = BASE_DIR / "templates"

sys.path.insert(0, str(SCRIPTS_DIR))
import cti_assess  # noqa: E402


class TestCtiAssess(unittest.TestCase):
    def assertNoDomainWarnings(self, warns: list[str], msg: object = None) -> None:
        filtered = (
            warns
            if cti_assess.jsonschema is not None
            else [w for w in warns if "jsonschema is not installed; running partial stdlib fallback validation." not in w]
        )
        self.assertEqual(filtered, [], msg if msg is not None else filtered)

    def test_all_examples_validate_cleanly(self) -> None:
        files = cti_assess.discover_assessment_files(EXAMPLES_DIR)
        self.assertEqual(len(files), 8)
        for p in files:
            data = cti_assess.load_record(p)
            errs, warns = cti_assess.validate_record(data, p)
            self.assertEqual(errs, [], f"Validation errors in {p}: {errs}")
            self.assertNoDomainWarnings(warns, f"Unexpected warnings in {p}: {warns}")

    def test_real_world_examples_suite_invariants(self) -> None:
        files = cti_assess.discover_assessment_files(EXAMPLES_DIR)
        seen_sats: set[str] = set()
        by_id_ver: dict[tuple[str, int], tuple[Path, dict]] = {}
        for p in files:
            data = cti_assess.load_record(p)
            key = (data["assessment_id"], int(data["version"]))
            by_id_ver[key] = (p, data)
            l0 = cti_assess.build_l0_entry(data, p)
            self.assertLess(l0["approx_tokens"], 220, f"L0 too large for {key}: {l0['approx_tokens']}")
            if data["assessment_id"] == "ASM-2026-001":
                if int(data["version"]) == 1:
                    self.assertEqual(data["status"], "superseded")
                    self.assertGreaterEqual(len(data["reviews"]), 1)
                else:
                    self.assertEqual(data["status"], "amended")
                    self.assertEqual(data["judgment"]["effective_judgment"]["set_by"], "human-overridden")
                    self.assertEqual(data["judgment"]["calibration"]["outcome"], "falsified")
                    self.assertTrue(
                        any(lk["relationship"] == "supersedes" and lk["target_id"] == "ASM-2026-001@v1" for lk in (data.get("links") or []))
                    )
            else:
                self.assertEqual(data["reviews"], [], f"Expected unreviewed record: {p}")
                self.assertEqual(data["judgment"]["effective_judgment"]["set_by"], "ai-unreviewed")
            for art in data.get("sat_artifacts") or []:
                seen_sats.add(art["technique"])
            full_md = cti_assess.render_markdown(data, p, blind=False)
            blind_md = cti_assess.render_markdown(data, p, blind=True)
            self.assertIn("UNANCHORED BLIND REVIEW VIEW", blind_md)
            self.assertNotIn("AI vs. Effective Human Judgment Diff", blind_md)
            self.assertNotIn("**(Leading)**", blind_md)
            self.assertTrue(len(full_md) > 100)

        expected_sats = {
            "quality-of-info",
            "ach",
            "kac",
            "devils-advocacy",
            "indicators-signposts",
            "cluster-diamond",
            "chronology",
            "deception-check",
            "scenario-foresight",
        }
        self.assertEqual(seen_sats, expected_sats)

        # ASM-2026-002 hydrates local L2 snapshots (deduplicated via _hydrated_snapshot_same_as on E3-E8) and passes dry-run ACH recalculation
        p002, rec002 = by_id_ver[("ASM-2026-002", 1)]
        l2 = cti_assess.build_l2_projection(rec002, p002)
        self.assertIn("_hydrated_snapshot", l2["evidence"][0])
        self.assertIn("_hydrated_snapshot", l2["evidence"][1])
        for idx in range(2, 8):
            self.assertEqual(l2["evidence"][idx].get("_hydrated_snapshot_same_as"), "E1")
        self.assertEqual(cti_assess.compute_unique_source_count(rec002), 1)
        ach_res = cti_assess.recalc_ach_record(p002, dry_run=True)
        self.assertIn("sensitivity", ach_res)
        self.assertEqual(ach_res["sensitivity"].get("tied_leading_hypothesis_ids"), ["H1", "H2"])

        # ASM-2026-003 reports single-vendor GTIG concentration (E4 baseline-context excluded)
        _, rec003 = by_id_ver[("ASM-2026-003", 1)]
        self.assertEqual(cti_assess.compute_unique_source_count(rec003), 1)

        # ASM-2026-004 halts at collection-gap with concrete gaps and interim_posture
        p004, rec004 = by_id_ver[("ASM-2026-004", 1)]
        self.assertEqual(rec004["status"], "collection-gap")
        self.assertGreaterEqual(len(rec004.get("collection_gaps") or []), 1)
        self.assertTrue(rec004["decision_context"].get("interim_posture"))
        self.assertIn("Interim Defensive Posture:", cti_assess.render_markdown(rec004, p004, blind=False))
        self.assertIn("Interim Defensive Posture:", cti_assess.render_markdown(rec004, p004, blind=True))

        # Blast radius links ASM-2026-002#A3 -> ASM-2026-003 (and NOT ASM-2026-002#A1)
        br_a3 = cti_assess.compute_blast_radius(EXAMPLES_DIR, "ASM-2026-002#A3", flag_needs_review=False)
        self.assertIn("ASM-2026-003", br_a3["impacted_ids"])
        br_a1 = cti_assess.compute_blast_radius(EXAMPLES_DIR, "ASM-2026-002#A1", flag_needs_review=False)
        self.assertNotIn("ASM-2026-003", br_a1["impacted_ids"])

        # ASM-2026-006 demonstrates lightweight Tier 1 daily triage (quality-of-info only)
        _, rec006 = by_id_ver[("ASM-2026-006", 1)]
        self.assertEqual(rec006["tier"], 1)
        self.assertEqual(rec006["decision_context"]["decision_differential"], "low")
        self.assertEqual([a["technique"] for a in rec006["sat_artifacts"]], ["quality-of-info"])

        # ASM-2026-007 demonstrates Source Intake / Multi-Question Fan-Out reusing ASM-2026-004's snapshot
        _, rec007 = by_id_ver[("ASM-2026-007", 1)]
        self.assertEqual(rec007["decision_context"]["requirement_ids"], ["PIR-01", "PIR-02"])
        br_shared_snap = cti_assess.compute_blast_radius(
            EXAMPLES_DIR, "snapshots/ASM-2026-004-E1.json", flag_needs_review=False
        )
        self.assertIn("ASM-2026-004", br_shared_snap["impacted_ids"])
        self.assertIn("ASM-2026-007", br_shared_snap["impacted_ids"])
        q_pir02 = cti_assess.query_index(EXAMPLES_DIR, requirement="PIR-02", refresh=False)
        self.assertEqual({i["assessment_id"] for i in q_pir02["items"]}, {"ASM-2026-004", "ASM-2026-007"})

        # Calibration resolves ASM-2026-001 v2 outcome
        cal = cti_assess.compute_calibration(EXAMPLES_DIR)
        self.assertGreaterEqual(cal["resolved_count"], 1)

    def test_all_fixtures_validate_cleanly(self) -> None:
        files = cti_assess.discover_assessment_files(FIXTURES_DIR)
        self.assertEqual(len(files), 5)
        for p in files:
            data = cti_assess.load_record(p)
            errs, warns = cti_assess.validate_record(data, p)
            self.assertEqual(errs, [], f"Validation errors in {p}: {errs}")
            self.assertNoDomainWarnings(warns, f"Unexpected warnings in {p}: {warns}")

    def test_negative_missing_null_hypothesis(self) -> None:
        data = cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json")
        bad = copy.deepcopy(data)
        ach = next(a for a in bad["sat_artifacts"] if a["technique"] == "ach")
        for h in ach["hypotheses"]:
            h["is_null_or_alternative"] = False
        errs, _ = cti_assess.validate_record(bad, FIXTURES_DIR / "tier3-contested-attribution.json")
        self.assertTrue(any("is_null_or_alternative" in e or "contains" in e for e in errs), errs)

    def test_negative_ungrounded_citation(self) -> None:
        data = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        bad = copy.deepcopy(data)
        bad["claim"]["narrative"] += " Phantom claim [E99]."
        errs, _ = cti_assess.validate_record(bad, FIXTURES_DIR / "worked-example-assessment.json")
        self.assertTrue(any("E99" in e for e in errs), errs)

    def test_negative_endorsed_without_reviews(self) -> None:
        data = cti_assess.load_record(FIXTURES_DIR / "downstream-dependent-assessment.json")
        bad = copy.deepcopy(data)
        bad["reviews"] = []
        errs, _ = cti_assess.validate_record(bad, FIXTURES_DIR / "downstream-dependent-assessment.json")
        self.assertTrue(any("reviews" in e or "minItems" in e for e in errs), errs)

    def test_negative_ai_candidate_human_author(self) -> None:
        data = cti_assess.load_record(FIXTURES_DIR / "downstream-dependent-assessment.json")
        bad = copy.deepcopy(data)
        bad["status"] = "ai-candidate"
        bad["provenance"]["author_type"] = "human"
        bad["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
        errs, _ = cti_assess.validate_record(bad, FIXTURES_DIR / "downstream-dependent-assessment.json")
        self.assertTrue(len(errs) > 0, "Expected error for ai-candidate with author_type=human")

    def test_negative_ach_score_mismatch(self) -> None:
        data = cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json")
        bad = copy.deepcopy(data)
        ach = next(a for a in bad["sat_artifacts"] if a["technique"] == "ach")
        ach["hypotheses"][0]["inconsistency_score"] = 99
        errs, _ = cti_assess.validate_record(bad, FIXTURES_DIR / "tier3-contested-attribution.json")
        self.assertTrue(any("mismatch" in e for e in errs), errs)

    def test_snapshot_cli_and_hash_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "raw.txt"
            src.write_text("line1\r\nline2\r\n", encoding="utf-8")
            snap_out = tmp / "ex" / "snapshots" / "E1.txt"
            meta = cti_assess.create_snapshot(src, snap_out, base_dir=tmp / "ex")
            self.assertEqual(meta["snapshot_ref"], "snapshots/E1.txt")
            self.assertTrue(meta["content_hash"].startswith("sha256:"))
            self.assertEqual(len(meta["content_hash"]), 71)

            rec = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
            rec["evidence"][0]["snapshot_ref"] = meta["snapshot_ref"]
            rec["evidence"][0]["content_hash"] = meta["content_hash"]
            rec["evidence"][0]["captured_at"] = meta["captured_at"]
            rec_path = tmp / "ex" / "a.json"
            cti_assess.save_json(rec_path, rec)

            errs, _ = cti_assess.validate_record(rec, rec_path)
            self.assertEqual(errs, [])

            # Tamper with snapshot bytes -> validation must catch hash mismatch
            snap_out.write_text("line1\nTAMPERED\n", encoding="utf-8")
            errs, _ = cti_assess.validate_record(rec, rec_path)
            self.assertTrue(any("content_hash mismatch" in e for e in errs), errs)

    def test_collection_gap_invariant(self) -> None:
        p = FIXTURES_DIR / "collection-gap-clustering.json"
        data = cti_assess.load_record(p)
        errs, warns = cti_assess.validate_record(data, p)
        self.assertEqual(errs, [])
        self.assertNoDomainWarnings(warns)

        bad = copy.deepcopy(data)
        bad["collection_gaps"] = []
        errs, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(any("collection_gaps" in e or "minItems" in e for e in errs), errs)

    def test_circular_evidence_nonzero_ach_weight_rejected(self) -> None:
        rec = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        rec["sat_artifacts"].append(
            {
                "technique": "ach",
                "leading_hypothesis_id": "H1",
                "hypotheses": [
                    {"id": "H1", "label": "Single incident", "is_null_or_alternative": True, "inconsistency_score": 0},
                    {"id": "H2", "label": "Targeted campaign", "is_null_or_alternative": False, "inconsistency_score": 3},
                ],
                "evidence_matrix": [
                    {"evidence_ref": "E1", "weight": "high", "scores": {"H1": "C", "H2": "I"}, "ai_reasoning": "Single incident only."},
                    {"evidence_ref": "E2", "weight": "medium", "scores": {"H1": "I", "H2": "C"}, "ai_reasoning": "Circular echo of E1."},
                ],
            }
        )
        p = FIXTURES_DIR / "worked-example-assessment.json"
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertTrue(any("zero-circular" in e for e in errs), errs)

        # Switching circular row E2 to zero-circular passes with 0 penalty
        ach = next(a for a in rec["sat_artifacts"] if a["technique"] == "ach")
        ach["evidence_matrix"][1]["weight"] = "zero-circular"
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)

    def test_ach_sensitivity_and_close_call_overconfidence_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shutil.copytree(FIXTURES_DIR, tmp / "ex")
            target = tmp / "ex" / "tier3-contested-attribution.json"
            res = cti_assess.recalc_ach_record(target, dry_run=False)
            self.assertEqual(res["sensitivity"]["score_margin"], 1)
            self.assertEqual(res["sensitivity"]["runner_up_hypothesis_id"], "H3")
            self.assertTrue(res["sensitivity"]["close_call"])
            self.assertIn("E1", res["sensitivity"]["pivotal_evidence_refs"])

            # Overconfident judgment over a close_call ACH should emit a warning
            data = cti_assess.load_record(target)
            data["judgment"]["effective_judgment"]["estimative_probability"] = "highly-likely"
            data["judgment"]["effective_judgment"]["analytic_confidence"] = "high"
            errs, warns = cti_assess.validate_record(data, target)
            self.assertEqual(errs, [])
            self.assertTrue(any("close_call" in w for w in warns), warns)

    def test_tier3_low_decision_differential_warning(self) -> None:
        p = FIXTURES_DIR / "tier3-contested-attribution.json"
        data = cti_assess.load_record(p)
        data["decision_context"]["decision_differential"] = "none"
        errs, warns = cti_assess.validate_record(data, p)
        self.assertEqual(errs, [])
        self.assertTrue(any("decision_differential" in w for w in warns), warns)

    def test_review_verification_referential_integrity(self) -> None:
        p = FIXTURES_DIR / "tier3-contested-attribution.json"
        data = cti_assess.load_record(p)

        bad_ev = copy.deepcopy(data)
        bad_ev["reviews"][0]["verification"]["verified_evidence_refs"] = ["E99"]
        errs, _ = cti_assess.validate_record(bad_ev, p)
        self.assertTrue(any("E99" in e for e in errs), errs)

        bad_assump = copy.deepcopy(data)
        bad_assump["reviews"][0]["verification"]["reviewed_assumption_ids"] = []
        errs, _ = cti_assess.validate_record(bad_assump, p)
        self.assertTrue(any("high-fragility" in e and "A1" in e for e in errs), errs)

    def test_recalc_ach_override_preserves_ai_score_and_updates_lead(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shutil.copytree(FIXTURES_DIR, tmp / "ex")
            target = tmp / "ex" / "tier3-contested-attribution.json"
            res = cti_assess.recalc_ach_record(
                target,
                override_specs=["E1:H1=I"],
                reviewer="analyst:test",
                reason="Loader shared on commodity forum.",
                dry_run=False,
            )
            self.assertEqual(res["scores"]["H1"], 6)
            self.assertEqual(res["scores"]["H3"], 4)
            self.assertEqual(res["leading_hypothesis_id"], "H3")
            wp = cti_assess.load_json(tmp / "ex" / "workpapers" / "ASM-2026-002.ach.json")
            e1 = next(r for r in wp["evidence_matrix"] if r["evidence_ref"] == "E1")
            self.assertEqual(e1["scores"]["H1"], "C")
            self.assertEqual(e1["human_overrides"][-1]["new_score"], "I")
            errs, _ = cti_assess.validate_record(cti_assess.load_record(target), target)
            self.assertEqual(errs, [])

    def test_projection_token_budgets_and_l2_snapshot_hydration(self) -> None:
        p = FIXTURES_DIR / "tier3-contested-attribution.json"
        rec = cti_assess.load_record(p)
        l0 = cti_assess.build_l0_entry(rec, p)
        l1 = cti_assess.build_l1_projection(rec)
        l2 = cti_assess.build_l2_projection(rec, p)
        t0, t1, t2 = l0["approx_tokens"], cti_assess.approx_tokens(l1), cti_assess.approx_tokens(l2)
        self.assertLess(t0, 240, f"L0 entry too large: {t0} tokens")
        self.assertIsInstance(l0["fragile_assumptions"][0], dict)
        self.assertIn("statement", l0["fragile_assumptions"][0])
        self.assertLess(t0, t1)
        self.assertLess(t1, t2)
        self.assertNotIn("_hydrated_snapshot", l1["evidence"][0])
        self.assertIn("_hydrated_snapshot", l2["evidence"][0])
        self.assertEqual(l2["evidence"][0]["_hydrated_snapshot"]["binary_comparison"]["matching_functions"], 37)

    def test_blast_radius_direct_and_flag(self) -> None:
        res = cti_assess.compute_blast_radius(FIXTURES_DIR, "ASM-2026-002#A1", flag_needs_review=False)
        self.assertIn("ASM-2026-003", res["direct"])
        self.assertEqual(res["impacted_ids"], ["ASM-2026-003"])

        with tempfile.TemporaryDirectory() as td:
            tmp_ex = Path(td) / "examples"
            shutil.copytree(FIXTURES_DIR, tmp_ex)
            flagged = cti_assess.compute_blast_radius(
                tmp_ex, "ASM-2026-002#A1", flag_needs_review=True, flagged_by="analyst:test"
            )
            self.assertEqual(flagged["flagged_needs_review"], ["ASM-2026-003"])
            updated = cti_assess.load_json(tmp_ex / "downstream-dependent-assessment.json")
            self.assertEqual(updated["status"], "needs-review")
            self.assertEqual(updated["reviews"][-1]["decision"], "flag-needs-review")
            errs, _ = cti_assess.validate_record(updated, tmp_ex / "downstream-dependent-assessment.json")
            self.assertEqual(errs, [])

    def test_blind_render_hides_ai_judgment_and_shows_worksheet(self) -> None:
        p = FIXTURES_DIR / "tier3-contested-attribution.json"
        rec = cti_assess.load_record(p)
        full_md = cti_assess.render_markdown(rec, p, blind=False)
        blind_md = cti_assess.render_markdown(rec, p, blind=True)

        self.assertIn("AI vs. Effective Human Judgment Diff", full_md)
        self.assertIn("**(Leading)**", full_md)
        self.assertIn("UNANCHORED BLIND REVIEW VIEW", blind_md)
        self.assertIn("Reviewer Blind Call Worksheet", blind_md)
        self.assertNotIn("AI vs. Effective Human Judgment Diff", blind_md)
        self.assertNotIn("**(Leading)**", blind_md)
        self.assertNotIn("Effective PHIA", blind_md)

    def test_cluster_diamond_and_scenario_foresight_validation_and_render(self) -> None:
        p = FIXTURES_DIR / "collection-gap-clustering.json"
        rec = cti_assess.load_record(p)
        rec["sat_artifacts"].append(
            {
                "technique": "scenario-foresight",
                "drivers": ["Broker pricing", "VPN patch lag"],
                "scenarios": [
                    {
                        "id": "SC1",
                        "label": "Continued broker handoffs",
                        "framing": "baseline",
                        "preconditions": "Edge VPN exposure remains widespread.",
                        "implications": "Expect rapid affiliate pivots post-compromise.",
                        "evidence_refs": ["E1", "E2"],
                    },
                    {
                        "id": "SC2",
                        "label": "Direct operator consolidation",
                        "framing": "plausible-alternative",
                        "preconditions": "IABs retain access internally for extortion.",
                        "implications": "Infrastructure overlap increases across incidents.",
                        "evidence_refs": ["E3"],
                    },
                ],
            }
        )
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)
        md = cti_assess.render_markdown(rec, p)
        self.assertIn("Diamond Model", md)
        self.assertIn("handoff-iab-to-affiliate", md)
        self.assertIn("Scenario & Foresight Analysis", md)

        # Unknown evidence_ref inside scenario must fail
        bad = copy.deepcopy(rec)
        sc = next(a for a in bad["sat_artifacts"] if a["technique"] == "scenario-foresight")
        sc["scenarios"][0]["evidence_refs"].append("E99")
        errs, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(any("E99" in e for e in errs), errs)

    def test_calibration_process_audit_and_prevented_outcomes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_dir = Path(td)
            a1 = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
            a1["judgment"]["calibration"] = {
                "outcome": "falsified",
                "resolved_at": "2026-12-21T00:00:00Z",
                "resolution_note": "No campaign emerged.",
            }
            a2 = cti_assess.load_record(FIXTURES_DIR / "downstream-dependent-assessment.json")
            a2["judgment"]["calibration"] = {
                "outcome": "prevented-by-action",
                "resolved_at": "2026-12-21T00:00:00Z",
                "resolution_note": "Controls deployed before exploitation.",
            }
            (tmp_dir / "a1.json").write_text(json.dumps(a1), encoding="utf-8")
            (tmp_dir / "a2.json").write_text(json.dumps(a2), encoding="utf-8")

            cal = cti_assess.compute_calibration(tmp_dir)
            # Only binary falsified enters Brier mean; prevented-by-action counted separately
            self.assertEqual(cal["resolved_count"], 1)
            self.assertEqual(cal["resolution_breakdown"]["falsified"], 1)
            self.assertEqual(cal["resolution_breakdown"]["prevented-by-action"], 1)
            self.assertAlmostEqual(cal["ai_mean_brier"], 0.65 ** 2, places=4)
            self.assertAlmostEqual(cal["effective_mean_brier"], 0.45 ** 2, places=4)
            pa = cal["process_audit"]
            self.assertEqual(pa["reviewed_count"], 2)
            self.assertEqual(pa["decisions"]["amended"], 1)
            self.assertEqual(pa["probability_shifts"]["downgraded"], 1)
            self.assertEqual(pa["unanchored_review_count"], 1)
            self.assertEqual(pa["total_assumption_overrides"], 1)

    def test_blind_render_eliminates_ai_conclusion_leaks(self) -> None:
        # ACH + Devil's Advocacy + Decision Context
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_ach = cti_assess.load_record(p_ach)
        blind_ach = cti_assess.render_markdown(rec_ach, p_ach, blind=True)
        full_ach = cti_assess.render_markdown(rec_ach, p_ach, blind=False)

        self.assertIn("- **Decision Path A:**", blind_ach)
        self.assertIn("- **Decision Path B:**", blind_ach)
        self.assertNotIn("If Leading Holds", blind_ach)
        self.assertNotIn("If Alternative Holds", blind_ach)
        self.assertIn("| Hypothesis | Label | Null/Alt? |", blind_ach)
        self.assertNotIn("Inconsistency Score", blind_ach)
        self.assertNotIn("runner_up=", blind_ach)
        self.assertNotIn("margin=", blind_ach)
        self.assertNotIn("Devil's Advocacy (Target:", blind_ach)
        self.assertNotIn("## SAT: Devil's Advocacy", blind_ach)
        light_ach = cti_assess.render_markdown(rec_ach, p_ach, light_blind=True)
        self.assertIn("Devil's Advocacy hidden in blind mode", light_ach)
        self.assertNotIn("The same evidence strongly supports H1", blind_ach)
        self.assertNotIn("Independent IR or TIP evidence linking", blind_ach)
        self.assertIn("Devil's Advocacy (Target:", full_ach)
        self.assertIn("Inconsistency Score", full_ach)

        # Diamond Model cluster-diamond
        p_dm = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        rec_dm = cti_assess.load_record(p_dm)
        blind_dm = cti_assess.render_markdown(rec_dm, p_dm, blind=True)
        full_dm = cti_assess.render_markdown(rec_dm, p_dm, blind=False)
        self.assertIn("## SAT: Intrusion Clustering - Diamond Model\n", blind_dm)
        self.assertNotIn("handoff-iab-to-affiliate", blind_dm)
        self.assertIn("handoff-iab-to-affiliate", full_dm)

    def test_ach_sensitivity_swing_and_independence_groups(self) -> None:
        p_fix = FIXTURES_DIR / "tier3-contested-attribution.json"
        res_fix = cti_assess.recalc_ach_record(p_fix, dry_run=True)
        self.assertEqual(res_fix["sensitivity"]["pivotal_evidence_refs"], ["E1", "E2", "E5", "E7", "E9"])
        self.assertNotIn("pivotal_independence_groups", res_fix["sensitivity"])

        p_ex = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        res_ex = cti_assess.recalc_ach_record(p_ex, dry_run=True)
        self.assertEqual(res_ex["sensitivity"]["score_margin"], 0)
        self.assertTrue(res_ex["sensitivity"]["close_call"])
        self.assertEqual(res_ex["sensitivity"]["pivotal_evidence_refs"], [])
        self.assertEqual(res_ex["sensitivity"].get("tied_leading_hypothesis_ids"), ["H1", "H2"])
        self.assertNotIn("pivotal_independence_groups", res_ex["sensitivity"])

        # When E6/E8 penalize H1, narrow H2 lead surfaces pivotal rows & vendor independence_group
        res_lead = cti_assess.recalc_ach_record(
            p_ex,
            override_specs=["E6:H1=I", "E8:H1=I"],
            reviewer="analyst:test",
            reason="Test narrow H2 lead sensitivity.",
            dry_run=True,
        )
        self.assertEqual(res_lead["leading_hypothesis_id"], "H2")
        self.assertEqual(res_lead["sensitivity"]["pivotal_evidence_refs"], ["E6", "E8"])
        self.assertEqual(
            res_lead["sensitivity"].get("pivotal_independence_groups"),
            ["gtig-mandiant"],
        )

    def test_multi_id_citation_grounding(self) -> None:
        self.assertEqual(cti_assess.extract_citations("See [E1, E5, E7] and [E2]."), ["E1", "E5", "E7", "E2"])
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        data = cti_assess.load_record(p)
        errs, _ = cti_assess.validate_record(data, p)
        self.assertEqual(errs, [], errs)

        bad = copy.deepcopy(data)
        bad["claim"]["narrative"] += " Extra [E1, E99]."
        errs, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(any("E99" in e for e in errs), errs)
        self.assertFalse(any("'[E1]'" in e for e in errs), errs)

    def test_single_source_concentration_tracking_and_warnings(self) -> None:
        p = EXAMPLES_DIR / "artex-agentic-foresight.json"
        data = cti_assess.load_record(p)
        self.assertEqual(cti_assess.compute_unique_source_count(data), 1)
        l0 = cti_assess.build_l0_entry(data, p)
        self.assertEqual(l0["unique_source_count"], 1)
        # Documented moderate confidence with QoI corroboration_gaps emits 0 warnings
        _, warns = cti_assess.validate_record(data, p)
        self.assertNoDomainWarnings(warns, warns)

        # Single-source high confidence -> warning
        high_conf = copy.deepcopy(data)
        high_conf["judgment"]["effective_judgment"]["analytic_confidence"] = "high"
        _, warns_high = cti_assess.validate_record(high_conf, p)
        self.assertTrue(
            any("single-source concentration" in w.lower() and "unique_source_count" in w for w in warns_high),
            warns_high,
        )

        # Single-source moderate confidence without QoI corroboration_gaps -> warning
        no_qoi = copy.deepcopy(data)
        for art in no_qoi["sat_artifacts"]:
            if art.get("technique") == "quality-of-info":
                art["corroboration_gaps"] = []
        _, warns_mod = cti_assess.validate_record(no_qoi, p)
        self.assertTrue(
            any("single-source concentration" in w.lower() and "corroboration_gaps" in w for w in warns_mod),
            warns_mod,
        )

        # Circular evidence items must not inflate unique_source_count
        p_pl = EXAMPLES_DIR / "promptlock-circularity-audit.json"
        pl = cti_assess.load_record(p_pl)
        self.assertEqual(cti_assess.compute_unique_source_count(pl), 2)

        # Explicit source_group collapses distinct source_ref URLs
        grouped = copy.deepcopy(pl)
        for ev in grouped["evidence"]:
            ev["source_group"] = "single-bundle"
        self.assertEqual(cti_assess.compute_unique_source_count(grouped), 1)

    def test_sat_cross_reference_referential_integrity(self) -> None:
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        data = cti_assess.load_record(p)

        bad_da = copy.deepcopy(data)
        da = next(a for a in bad_da["sat_artifacts"] if a["technique"] == "devils-advocacy")
        da["target_hypothesis_id"] = "H99"
        errs, _ = cti_assess.validate_record(bad_da, p)
        self.assertTrue(any("H99" in e and "devils-advocacy" in e for e in errs), errs)

        bad_sp = copy.deepcopy(data)
        sp = next(a for a in bad_sp["sat_artifacts"] if a["technique"] == "indicators-signposts")
        sp["signposts"][0]["target_hypothesis_id"] = "SC99"
        errs, _ = cti_assess.validate_record(bad_sp, p)
        self.assertTrue(any("SC99" in e and "indicators-signposts" in e for e in errs), errs)

        p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        gap_data = cti_assess.load_record(p_gap)
        bad_gap = copy.deepcopy(gap_data)
        bad_gap["collection_gaps"][0]["resolves"].append("Z99")
        errs, _ = cti_assess.validate_record(bad_gap, p_gap)
        self.assertTrue(any("Z99" in e and "collection_gaps" in e for e in errs), errs)

    def test_skill_chain_enum_rejects_prefixed_names(self) -> None:
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        bad = cti_assess.load_record(p)
        bad["provenance"]["skill_chain"] = ["cti-sat-ach"]
        errs, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(any("cti-sat-ach" in e or "skill_chain" in e for e in errs), errs)

    def test_review_record_workflow_and_pre_save_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shutil.copytree(EXAMPLES_DIR, tmp / "ex")
            target = tmp / "ex" / "unc6201-grimbolt-attribution.json"
            target_init = cti_assess.load_record(target)
            target_init.get("provenance", {}).pop("formal_workpaper_ref", None)
            cti_assess.save_json(target, target_init)
            original_text = target.read_text(encoding="utf-8")

            # Reject endorse missing required high-fragility assumption A1 WITHOUT modifying disk
            summary_bad, errs_bad, _ = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Trying to endorse without checking A1.",
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=[],
                alternative_considered="Direct UNC5221 evolution remains a close alternative.",
            )
            self.assertFalse(summary_bad["saved"])
            self.assertTrue(any("high-fragility" in e and "A1" in e for e in errs_bad), errs_bad)
            self.assertEqual(target.read_text(encoding="utf-8"), original_text)

            # Valid endorse
            summary_ok, errs_ok, warns_ok = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Verified pivotal rows E6/E8 and reviewed A1.",
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Direct UNC5221 evolution remains plausible.",
                unanchored=True,
            )
            self.assertEqual(errs_ok, [], errs_ok)
            self.assertNoDomainWarnings(warns_ok, warns_ok)
            self.assertTrue(summary_ok["saved"])
            endorsed = cti_assess.load_record(target)
            self.assertEqual(endorsed["status"], "endorsed")
            self.assertEqual(endorsed["judgment"]["effective_judgment"]["set_by"], "human-endorsed")
            self.assertEqual(endorsed["reviews"][-1]["review_id"], "REV-001")
            self.assertTrue(endorsed["reviews"][-1]["verification"]["unanchored_review"])
            ev_map = {e["id"]: e for e in endorsed["evidence"]}
            self.assertTrue(ev_map["E6"]["verified_by_human"])
            self.assertTrue(ev_map["E8"]["verified_by_human"])

            # Valid amend with assumption override preserving ai_judgment
            ai_before = copy.deepcopy(endorsed["judgment"]["ai_judgment"])
            summary_am, errs_am, _ = cti_assess.review_record(
                target,
                decision="amend",
                reviewer="analyst:senior",
                rationale="Downgrading certainty pending second-vendor telemetry.",
                verified_evidence_refs=["E1", "E6"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Shared quartermaster vs direct evolution unresolved.",
                phia="unlikely",
                confidence="low",
                confidence_rationale="Insufficient independent corroboration.",
                assumption_override_specs=["A1=challenged"],
            )
            self.assertEqual(errs_am, [], errs_am)
            self.assertTrue(summary_am["saved"])
            amended = cti_assess.load_record(target)
            self.assertEqual(amended["status"], "amended")
            self.assertEqual(amended["judgment"]["ai_judgment"], ai_before)
            self.assertEqual(amended["judgment"]["effective_judgment"]["set_by"], "human-overridden")
            self.assertEqual(amended["judgment"]["effective_judgment"]["estimative_probability"], "unlikely")
            self.assertEqual(amended["reviews"][-1]["review_id"], "REV-002")
            self.assertEqual(amended["reviews"][-1]["assumption_overrides"], ["A1: unverified -> challenged"])
            self.assertTrue(
                any("A1: unverified -> challenged" in c for c in amended["reviews"][-1]["changes_made"])
            )
            kac = next(a for a in amended["sat_artifacts"] if a["technique"] == "kac")
            a1 = next(a for a in kac["assumptions"] if a["id"] == "A1")
            self.assertEqual(a1["status"], "challenged")

    def test_optional_pivots_and_no_unconfigured_tool_uris_in_examples(self) -> None:
        # Examples without configured pivots omit the Recommended Pivot column
        p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        gap_data = cti_assess.load_record(p_gap)
        errs, warns = cti_assess.validate_record(gap_data, p_gap)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)
        gap_md = cti_assess.render_markdown(gap_data, p_gap, blind=False)
        self.assertIn("## Collection Gaps\n", gap_md)
        self.assertNotIn("Recommended Pivot", gap_md)
        self.assertIn("**Subject:** `UNC6040` | **Compared Against:** `UNC6240`", gap_md)

        # Fixture with configured pivots keeps the Recommended Pivot column
        p_fix = FIXTURES_DIR / "collection-gap-clustering.json"
        fix_data = cti_assess.load_record(p_fix)
        errs_f, warns_f = cti_assess.validate_record(fix_data, p_fix)
        self.assertEqual(errs_f, [], errs_f)
        self.assertNoDomainWarnings(warns_f, warns_f)
        fix_md = cti_assess.render_markdown(fix_data, p_fix, blind=False)
        self.assertIn("## Collection Gaps & Recommended Pivots", fix_md)
        self.assertIn("Recommended Pivot", fix_md)

        # No example should contain unconfigured platform URI prefixes
        forbidden_prefixes = ("synapse://", "opencti://", "misp://", "siem://", "feed://")
        for p in cti_assess.discover_assessment_files(EXAMPLES_DIR):
            raw = p.read_text(encoding="utf-8")
            for prefix in forbidden_prefixes:
                self.assertNotIn(prefix, raw, f"Unexpected unconfigured URI '{prefix}' in {p}")

    def test_enrichment_observation_kind_validates(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["evidence"][0]["observation_kind"] = "enrichment"
        errs, warns = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)

    def test_l2_projection_hydrates_markdown_workpaper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wp_dir = tmp / "workpapers"
            wp_dir.mkdir()
            ev_md = wp_dir / "raw-dossier.md"
            sat_md = wp_dir / "qoi-notes.md"
            ev_md.write_text("# Upstream Dossier\nNeutral fact line.\n", encoding="utf-8")
            sat_md.write_text("# QoI Notes\nSingle upstream source.\n", encoding="utf-8")

            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["evidence"][0]["workpaper_ref"] = "workpapers/raw-dossier.md"
            rec["sat_artifacts"][0]["workpaper_ref"] = "workpapers/qoi-notes.md"
            rec_path = tmp / "assessment.json"
            cti_assess.save_json(rec_path, rec)

            l2 = cti_assess.build_l2_projection(rec, rec_path)
            self.assertEqual(
                l2["evidence"][0]["_hydrated_workpaper"],
                "# Upstream Dossier\nNeutral fact line.\n",
            )
            self.assertEqual(
                l2["sat_artifacts"][0]["_hydrated_workpaper"],
                "# QoI Notes\nSingle upstream source.\n",
            )

    def test_snapshot_non_json_fallback_warning_and_batch_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ex_dir = tmp / "ex"
            md_src = tmp / "notes.md"
            md_text = "# Raw Dossier\nNot JSON at all.\n"
            md_src.write_text(md_text, encoding="utf-8")

            # create_snapshot emits WARN when non-JSON source is written to .json
            misnamed_out = ex_dir / "snapshots" / "E1.json"
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                meta = cti_assess.create_snapshot(md_src, misnamed_out, base_dir=ex_dir)
            self.assertIn("WARN:", stderr_buf.getvalue())
            self.assertIn(".json", stderr_buf.getvalue())
            self.assertTrue(misnamed_out.exists())

            # build_l2_projection and index hydrate misnamed non-JSON snapshot cleanly
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["evidence"][0]["snapshot_ref"] = meta["snapshot_ref"]
            rec["evidence"][0]["content_hash"] = meta["content_hash"]
            rec["evidence"][0]["captured_at"] = meta["captured_at"]
            rec_path = ex_dir / "a.json"
            cti_assess.save_json(rec_path, rec)

            l2 = cti_assess.build_l2_projection(rec, rec_path)
            self.assertEqual(l2["evidence"][0]["_hydrated_snapshot"], md_text)

            idx_out = ex_dir / "index.jsonl"
            stdout_idx = io.StringIO()
            with contextlib.redirect_stdout(stdout_idx):
                rc_idx = cti_assess.main(["index", "--dir", str(ex_dir), "--output", str(idx_out), "--stats"])
            self.assertEqual(rc_idx, 0)
            self.assertTrue(idx_out.exists())
            self.assertIn(rec["assessment_id"], stdout_idx.getvalue())

            # Batch CLI snapshot <src1> <src2> --out-dir <dir> --relative-to <base>
            src1 = tmp / "alpha.txt"
            src2 = tmp / "beta.json"
            src1.write_text("alpha payload\n", encoding="utf-8")
            src2.write_text('{"ok": true}\n', encoding="utf-8")
            batch_out_dir = ex_dir / "snapshots" / "batch"
            stdout_snap = io.StringIO()
            with contextlib.redirect_stdout(stdout_snap):
                rc_snap = cti_assess.main(
                    [
                        "snapshot",
                        str(src1),
                        str(src2),
                        "--out-dir",
                        str(batch_out_dir),
                        "--relative-to",
                        str(ex_dir),
                    ]
                )
            self.assertEqual(rc_snap, 0)
            batch_meta = json.loads(stdout_snap.getvalue())
            self.assertIsInstance(batch_meta, list)
            self.assertEqual(len(batch_meta), 2)
            self.assertEqual(batch_meta[0]["snapshot_ref"], "snapshots/batch/alpha.txt")
            self.assertEqual(batch_meta[1]["snapshot_ref"], "snapshots/batch/beta.json")
            self.assertTrue((batch_out_dir / "alpha.txt").exists())
            self.assertTrue((batch_out_dir / "beta.json").exists())

    def test_snapshot_content_hash_strict_64_hex_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "raw.txt"
            src.write_text("snapshot body\n", encoding="utf-8")
            snap_out = tmp / "snapshots" / "E1.txt"
            meta = cti_assess.create_snapshot(src, snap_out, base_dir=tmp)

            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["evidence"][0]["snapshot_ref"] = meta["snapshot_ref"]
            rec["evidence"][0]["captured_at"] = meta["captured_at"]
            rec_path = tmp / "a.json"

            # Truncated 36-hex digest rejected by both schema regex and verification check
            trunc_hash = "sha256:" + ("a" * 36)
            rec["evidence"][0]["content_hash"] = trunc_hash
            errs_trunc, _ = cti_assess.validate_record(rec, rec_path)
            self.assertTrue(
                any("must be a full 64-hex sha256 digest" in e for e in errs_trunc),
                errs_trunc,
            )
            if cti_assess.jsonschema is not None:
                self.assertTrue(
                    any("does not match" in e and "sha256" in e for e in errs_trunc),
                    errs_trunc,
                )

            # Full 64-hex wrong digest rejected with content_hash mismatch
            wrong_hex = "0" * 64 if not meta["content_hash"].endswith("0" * 64) else "f" * 64
            rec["evidence"][0]["content_hash"] = f"sha256:{wrong_hex}"
            errs_wrong, _ = cti_assess.validate_record(rec, rec_path)
            self.assertTrue(
                any("content_hash mismatch" in e for e in errs_wrong),
                errs_wrong,
            )
            self.assertFalse(
                any("must be a full 64-hex" in e for e in errs_wrong),
                errs_wrong,
            )

    def test_discover_assessment_files_skips_inputs_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            keep = tmp / "valid-assessment.json"
            keep.write_text("{}", encoding="utf-8")
            inputs_dir = tmp / "inputs"
            inputs_dir.mkdir()
            (inputs_dir / "raw-dossier.json").write_text("{}", encoding="utf-8")
            nested_inputs = tmp / "sub" / "inputs"
            nested_inputs.mkdir(parents=True)
            (nested_inputs / "nested-raw.json").write_text("{}", encoding="utf-8")

            found = cti_assess.discover_assessment_files(tmp)
            self.assertEqual(found, [keep])

    def test_blind_render_leaks_parity_swap_and_graph_links(self) -> None:
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        base = cti_assess.load_record(p)
        rec = copy.deepcopy(base)
        rec["provenance"]["routing_rationale"] = "Routed to ACH because two vendors disagree on attribution."
        rec["links"] = [
            {
                "relationship": "depends_on",
                "target_type": "assumption",
                "target_id": "ASM-ST-001#A1",
                "note": "Upstream cluster continuity assumption.",
            },
            {
                "relationship": "depends_on",
                "target_type": "assumption",
                "target_id": "ASM-ST-001#A2",
            },
        ]
        kac = next(a for a in rec["sat_artifacts"] if a["technique"] == "kac")
        kac_stmt = kac["assumptions"][0]["statement"]
        kac_frag = kac["assumptions"][0]["fragility"]
        kac_status = kac["assumptions"][0]["status"]
        kac_impact = kac["assumptions"][0]["impact_if_wrong"]

        sp = next(a for a in rec["sat_artifacts"] if a["technique"] == "indicators-signposts")
        sp_obs = sp["signposts"][0]["observable"]
        sp_dir = sp["signposts"][0]["direction"]
        sp_tgt = sp["signposts"][0]["target_hypothesis_id"]

        blind_md = cti_assess.render_markdown(rec, p, blind=True)
        full_md = cti_assess.render_markdown(rec, p, blind=False)

        # Routing rationale hidden in blind mode, shown in full
        self.assertNotIn("routing=", blind_md)
        self.assertNotIn(rec["provenance"]["routing_rationale"], blind_md)
        self.assertIn("routing=", full_md)

        # Signpost direction and target hidden in blind mode; observable and blind note kept
        self.assertIn("Signpost direction and target hypothesis hidden in blind mode", blind_md)
        self.assertIn(sp_obs, blind_md)
        self.assertNotIn(f"(`{sp_dir}`", blind_md)
        self.assertNotIn(f"→ `{sp_tgt}`", blind_md)
        self.assertIn(f"→ `{sp_tgt}`", full_md)

        # KAC statements hidden in strict-blind (default); visible without *If wrong:* in light-blind
        self.assertNotIn(kac_stmt, blind_md)
        self.assertIn("local key assumption(s) hidden in strict-blind mode", blind_md)
        light_md = cti_assess.render_markdown(rec, p, light_blind=True)
        self.assertIn(kac_stmt, light_md)
        self.assertIn(f"fragility: `{kac_frag}`", light_md)
        self.assertIn(f"status: `{kac_status}`", light_md)
        self.assertNotIn("*If wrong:*", light_md)
        self.assertNotIn(kac_impact, light_md)
        self.assertIn("*If wrong:*", full_md)

        # Graph Links kept in blind view and upstream anchors listed in worksheet item 2
        self.assertIn("## Graph Links", blind_md)
        self.assertIn("`ASM-ST-001#A1`", blind_md)
        worksheet_part = blind_md.split("## Reviewer Blind Call Worksheet", 1)[1]
        self.assertIn("2. **Assumptions to verify after reveal (`--reviewed-assumptions`):**", worksheet_part)
        self.assertIn("`ASM-ST-001#A1`", worksheet_part)
        self.assertIn("`ASM-ST-001#A2`", worksheet_part)

        # Deterministic SHA-256 parity swap on Decision Path A / B
        id_even = "ASM-PARITY-0"
        id_odd = "ASM-PARITY-1"
        self.assertEqual(hashlib.sha256(id_even.encode("utf-8")).digest()[0] % 2, 0)
        self.assertEqual(hashlib.sha256(id_odd.encode("utf-8")).digest()[0] % 2, 1)

        rec_even = copy.deepcopy(rec)
        rec_even["assessment_id"] = id_even
        rec_even["decision_context"]["if_leading_holds"] = "Path ALPHA text."
        rec_even["decision_context"]["if_alternative_holds"] = "Path BETA text."

        rec_odd = copy.deepcopy(rec)
        rec_odd["assessment_id"] = id_odd
        rec_odd["decision_context"]["if_leading_holds"] = "Path ALPHA text."
        rec_odd["decision_context"]["if_alternative_holds"] = "Path BETA text."

        md_even = cti_assess.render_markdown(rec_even, p, blind=True)
        md_odd = cti_assess.render_markdown(rec_odd, p, blind=True)
        self.assertIn("- **Decision Path A:** Path ALPHA text.", md_even)
        self.assertIn("- **Decision Path B:** Path BETA text.", md_even)
        self.assertIn("- **Decision Path A:** Path BETA text.", md_odd)
        self.assertIn("- **Decision Path B:** Path ALPHA text.", md_odd)

    def test_cluster_diamond_cross_references(self) -> None:
        p = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["sat_artifacts"].append(
            {
                "technique": "indicators-signposts",
                "signposts": [
                    {"id": "SP-SC", "observable": "Obs 1", "direction": "strengthens", "target_hypothesis_id": "single-cluster"},
                    {"id": "SP-DA", "observable": "Obs 2", "direction": "weakens", "target_hypothesis_id": "distinct-actors"},
                    {"id": "SP-HO", "observable": "Obs 3", "direction": "strengthens", "target_hypothesis_id": "handoff-iab-to-affiliate"},
                ],
            }
        )
        rec["collection_gaps"][0]["resolves"] = [
            "single-cluster",
            "distinct-actors",
            "handoff-iab-to-affiliate",
        ]
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)

        # Unknown signpost target still fails
        bad_sp = copy.deepcopy(rec)
        sp_art = next(a for a in bad_sp["sat_artifacts"] if a["technique"] == "indicators-signposts")
        sp_art["signposts"][0]["target_hypothesis_id"] = "unknown-rel-id"
        errs_sp, _ = cti_assess.validate_record(bad_sp, p)
        self.assertTrue(any("unknown-rel-id" in e and "indicators-signposts" in e for e in errs_sp), errs_sp)

        # Unknown collection_gaps[].resolves[] still fails
        bad_gap = copy.deepcopy(rec)
        bad_gap["collection_gaps"][0]["resolves"].append("unknown-gap-target")
        errs_gap, _ = cti_assess.validate_record(bad_gap, p)
        self.assertTrue(any("unknown-gap-target" in e and "collection_gaps" in e for e in errs_gap), errs_gap)

    def test_l2_projection_deduplicates_shared_snapshots_and_workpapers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            snaps = tmp / "snapshots"
            wps = tmp / "workpapers"
            snaps.mkdir()
            wps.mkdir()
            snap_file = snaps / "shared.txt"
            wp_file = wps / "shared.md"
            snap_file.write_text("shared snapshot content\n", encoding="utf-8")
            wp_file.write_text("shared workpaper content\n", encoding="utf-8")

            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            snap_hash = cti_assess.compute_snapshot_sha256(snap_file)
            self.assertGreaterEqual(len(rec["evidence"]), 2)
            for ev in rec["evidence"][:2]:
                ev["snapshot_ref"] = "snapshots/shared.txt"
                ev["content_hash"] = snap_hash
                ev["workpaper_ref"] = "workpapers/shared.md"
            rec_path = tmp / "a.json"
            cti_assess.save_json(rec_path, rec)

            first_id = rec["evidence"][0]["id"]
            l2 = cti_assess.build_l2_projection(rec, rec_path)
            self.assertEqual(l2["evidence"][0]["_hydrated_snapshot"], "shared snapshot content\n")
            self.assertEqual(l2["evidence"][0]["_hydrated_workpaper"], "shared workpaper content\n")
            self.assertNotIn("_hydrated_snapshot_same_as", l2["evidence"][0])
            self.assertNotIn("_hydrated_workpaper_same_as", l2["evidence"][0])

            self.assertNotIn("_hydrated_snapshot", l2["evidence"][1])
            self.assertNotIn("_hydrated_workpaper", l2["evidence"][1])
            self.assertEqual(l2["evidence"][1]["_hydrated_snapshot_same_as"], first_id)
            self.assertEqual(l2["evidence"][1]["_hydrated_workpaper_same_as"], first_id)

    def test_unique_source_count_excludes_external_circular_ref(self) -> None:
        rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
        before_count = cti_assess.compute_unique_source_count(rec)
        qoi = next(a for a in rec["sat_artifacts"] if a["technique"] == "quality-of-info")
        ev_id = rec["evidence"][0]["id"]
        qoi["circularity_flags"].append(
            {
                "evidence_ref": ev_id,
                "derived_from_ref": "ASM-ST-001",
                "note": "Re-uses evidence summarized in upstream assessment ASM-ST-001.",
            }
        )
        after_count = cti_assess.compute_unique_source_count(rec)
        self.assertEqual(after_count, before_count - 1)

    def test_activity_status_claim_type_and_routing_rationale_bounds(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["claim"]["type"] = "activity-status"
        rec["provenance"]["routing_rationale"] = "r" * 450
        errs_ok, warns_ok = cti_assess.validate_record(rec, p)
        self.assertEqual(errs_ok, [], errs_ok)
        self.assertNoDomainWarnings(warns_ok, warns_ok)

        too_long = copy.deepcopy(rec)
        too_long["provenance"]["routing_rationale"] = "r" * 501
        errs_long, _ = cti_assess.validate_record(too_long, p)
        self.assertTrue(
            any("routing_rationale" in e for e in errs_long),
            errs_long,
        )

    def test_render_markdown_polish_and_collection_gap_decision_paths(self) -> None:
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["evidence"][0]["source_group"] = "vendor-bundle-1"
        rec["provenance"]["model"] = None
        rec["provenance"]["prompt_template_hash"] = None
        qoi = next(a for a in rec["sat_artifacts"] if a["technique"] == "quality-of-info")
        qoi["source_assessments"] = [
            {
                "evidence_ref": rec["evidence"][0]["id"],
                "grade_summary": "primary / B2",
                "note": "First-party IR observation.",
            }
        ]
        qoi["corroboration_gaps"] = ["Gap one.", "Gap two."]
        qoi["deception_flags"] = ["Flag one.", "Flag two."]
        da = next(a for a in rec["sat_artifacts"] if a["technique"] == "devils-advocacy")
        da["key_weaknesses"] = ["Weakness one.", "Weakness two."]

        full_md = cti_assess.render_markdown(rec, p, blind=False)
        ev_hdr_idx = full_md.index("## Evidence & Source Grading")
        uniq_idx = full_md.index("**Unique Independent Sources:**")
        table_idx = full_md.index("| ID | Kind | Verified |")
        self.assertLess(ev_hdr_idx, uniq_idx)
        self.assertLess(uniq_idx, table_idx)
        self.assertIn("grp:vendor-bundle-1", full_md)
        self.assertIn("- **Source Assessments:**", full_md)
        self.assertIn(f"`{rec['evidence'][0]['id']}` (`primary / B2`): First-party IR observation.", full_md)
        self.assertNotIn(".; ", full_md)
        self.assertNotIn("model=None", full_md)
        self.assertNotIn("model=`None`", full_md)
        self.assertNotIn("prompt_hash=None", full_md)
        self.assertNotIn("prompt_hash=`None`", full_md)

        # collection-gap uses Decision Path A / B even in full (blind=False) render
        p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        gap_rec = copy.deepcopy(cti_assess.load_record(p_gap))
        gap_rec["decision_context"]["if_leading_holds"] = "Investigate handoff."
        gap_rec["decision_context"]["if_alternative_holds"] = "Treat as distinct."
        gap_full_md = cti_assess.render_markdown(gap_rec, p_gap, blind=False)
        self.assertIn("- **Decision Path A:** Investigate handoff.", gap_full_md)
        self.assertIn("- **Decision Path B:** Treat as distinct.", gap_full_md)
        self.assertNotIn("If Leading Holds", gap_full_md)
        self.assertNotIn("If Alternative Holds", gap_full_md)

    def test_recalc_ach_auto_inits_missing_scores_and_sensitivity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shutil.copytree(FIXTURES_DIR, tmp / "ex")
            target = tmp / "ex" / "tier3-contested-attribution.json"
            data = cti_assess.load_record(target)
            ach = next(a for a in data["sat_artifacts"] if a["technique"] == "ach")
            for h in ach["hypotheses"]:
                h.pop("inconsistency_score", None)
            ach.pop("sensitivity", None)
            cti_assess.save_json(target, data)

            res = cti_assess.recalc_ach_record(target, dry_run=False)
            self.assertEqual(res["leading_hypothesis_id"], "H1")
            self.assertEqual(res["sensitivity"]["score_margin"], 1)

            reloaded = cti_assess.load_record(target)
            ach_re = next(a for a in reloaded["sat_artifacts"] if a["technique"] == "ach")
            self.assertIn("sensitivity", ach_re)
            for h in ach_re["hypotheses"]:
                self.assertIn("inconsistency_score", h)
                self.assertIsInstance(h["inconsistency_score"], int)
            errs, _ = cti_assess.validate_record(reloaded, target)
            self.assertEqual(errs, [], errs)

    def test_l0_entry_preserves_140_char_fragile_assumption_statement(self) -> None:
        rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json"))
        stmt_160 = "A" * 100 + "B" * 40 + "C" * 20
        kac = next(a for a in rec["sat_artifacts"] if a["technique"] == "kac")
        kac["assumptions"][0]["fragility"] = "high"
        kac["assumptions"][0]["statement"] = stmt_160

        l0 = cti_assess.build_l0_entry(rec)
        frag_stmt = l0["fragile_assumptions"][0]["statement"]
        self.assertEqual(len(frag_stmt), 140)
        self.assertEqual(frag_stmt, stmt_160[:140])

    def test_review_accepts_linked_upstream_assumption_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "downstream-dependent-assessment.json"
            shutil.copy2(FIXTURES_DIR / "downstream-dependent-assessment.json", target)

            summary_ok, errs_ok, warns_ok = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Verified local A1 and linked upstream anchor ASM-2026-002#A1.",
                verified_evidence_refs=["E1", "E2"],
                reviewed_assumption_ids=["A1", "ASM-2026-002#A1"],
                alternative_considered="Broad RMM allow-listing remains an alternative.",
            )
            self.assertTrue(summary_ok["saved"])
            self.assertEqual(errs_ok, [], errs_ok)
            self.assertNoDomainWarnings(warns_ok, warns_ok)

            reloaded = cti_assess.load_record(target)
            errs_val, _ = cti_assess.validate_record(reloaded, target)
            self.assertEqual(errs_val, [], errs_val)

            summary_bad, errs_bad, _ = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Attempt with unlinked unknown upstream anchor.",
                verified_evidence_refs=["E1", "E2"],
                reviewed_assumption_ids=["A1", "ASM-9999-999#A1"],
                alternative_considered="Broad RMM allow-listing remains an alternative.",
            )
            self.assertFalse(summary_bad["saved"])
            self.assertTrue(any("ASM-9999-999#A1" in e for e in errs_bad), errs_bad)

    def test_calibration_preserves_metrics_after_needs_review_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_dir = Path(td)
            target = tmp_dir / "downstream.json"
            rec = cti_assess.load_record(FIXTURES_DIR / "downstream-dependent-assessment.json")
            rec["status"] = "ai-candidate"
            rec["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
            rec["reviews"] = []
            cti_assess.save_json(target, rec)

            summary, errs, _ = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Unanchored endorsement before upstream assumption invalidated.",
                verified_evidence_refs=["E1", "E2"],
                reviewed_assumption_ids=["A1", "ASM-2026-002#A1"],
                alternative_considered="Evaluated broad RMM controls.",
                unanchored=True,
            )
            self.assertTrue(summary["saved"])
            self.assertEqual(errs, [], errs)

            flagged = cti_assess.compute_blast_radius(
                tmp_dir, "ASM-2026-002#A1", flag_needs_review=True, flagged_by="analyst:lead"
            )
            self.assertEqual(flagged["flagged_needs_review"], ["ASM-2026-003"])
            self.assertEqual(cti_assess.load_record(target)["status"], "needs-review")

            pa = cti_assess.compute_calibration(tmp_dir)["process_audit"]
            self.assertEqual(pa["reviewed_count"], 1)
            self.assertEqual(pa["decisions"]["endorsed"], 1)
            self.assertEqual(pa["unanchored_review_count"], 1)
            self.assertLessEqual(pa["unanchored_review_count"], pa["reviewed_count"])

    def test_validation_readable_maxlength_and_sat_oneof_errors(self) -> None:
        if cti_assess.jsonschema is None:
            self.skipTest("jsonschema not installed")

        p_work = FIXTURES_DIR / "worked-example-assessment.json"
        long_claim = copy.deepcopy(cti_assess.load_record(p_work))
        long_claim["claim"]["narrative"] = "x" * 801
        errs_claim, _ = cti_assess.validate_record(long_claim, p_work)
        self.assertTrue(
            any("exceeds maxLength 800 (got 801 chars)" in e for e in errs_claim),
            errs_claim,
        )

        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        long_da = copy.deepcopy(cti_assess.load_record(p_ach))
        da_idx = next(i for i, a in enumerate(long_da["sat_artifacts"]) if a["technique"] == "devils-advocacy")
        long_da["sat_artifacts"][da_idx]["counter_narrative"] = "y" * 601
        errs_da, _ = cti_assess.validate_record(long_da, p_ach)
        self.assertTrue(
            any(
                f"sat_artifacts.{da_idx}.counter_narrative" in e and "exceeds maxLength 600" in e
                for e in errs_da
            ),
            errs_da,
        )
        self.assertFalse(any("{'technique':" in e for e in errs_da), errs_da)

    def test_strict_blind_masks_ach_cells_and_standalone_critique_visible(self) -> None:
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_ach = cti_assess.load_record(p_ach)
        ach = next(a for a in rec_ach["sat_artifacts"] if a["technique"] == "ach")
        rows, _ = cti_assess.load_ach_matrix(ach, p_ach)
        self.assertTrue(len(rows) > 0)

        strict_md = cti_assess.render_markdown(rec_ach, p_ach, strict_blind=True)
        blind_md = cti_assess.render_markdown(rec_ach, p_ach, blind=True)
        light_md = cti_assess.render_markdown(rec_ach, p_ach, light_blind=True)

        # Wave 2: --blind defaults to strict mode; --light-blind opts into lighter mode
        self.assertEqual(strict_md, blind_md)
        self.assertIn("strict-blind mode", strict_md)
        self.assertIn("*(hidden in strict-blind mode)*", strict_md)
        self.assertNotIn("*(hidden in strict-blind mode)*", light_md)
        self.assertIn("UNANCHORED BLIND REVIEW VIEW - LIGHT", light_md)

        strict_matrix = strict_md.split("## SAT: Analysis of Competing Hypotheses", 1)[1].split("\n## ", 1)[0]
        light_matrix = light_md.split("## SAT: Analysis of Competing Hypotheses", 1)[1].split("\n## ", 1)[0]
        for score_tok in ("`CC`", "`C`", "`I`", "`II`"):
            self.assertNotIn(score_tok, strict_matrix)
        self.assertTrue(any(tok in light_matrix for tok in ("`CC`", "`C`", "`I`", "`II`")))

        for row in rows:
            self.assertNotIn(row["ai_reasoning"], strict_md)
            self.assertIn(row["ai_reasoning"], light_md)

        # Standalone challenges critique with only devils-advocacy stays visible in blind=True
        p_crit = FIXTURES_DIR / "worked-example-assessment.json"
        crit = copy.deepcopy(cti_assess.load_record(p_crit))
        crit["links"] = [
            {
                "relationship": "challenges",
                "target_type": "assessment",
                "target_id": "ASM-2026-002",
            }
        ]
        crit["sat_artifacts"] = [
            {
                "technique": "devils-advocacy",
                "target_hypothesis_id": "H1",
                "counter_narrative": "Standalone red-team counter-narrative remains visible.",
                "key_weaknesses": ["Single-source dependency."],
                "flip_condition": "Independent IR telemetry contradicts the target claim.",
            }
        ]
        crit_blind_md = cti_assess.render_markdown(crit, p_crit, blind=True)
        self.assertIn("Standalone red-team counter-narrative remains visible.", crit_blind_md)
        self.assertIn("Independent IR telemetry contradicts the target claim.", crit_blind_md)

    def test_endorse_clears_stale_unreviewed_rationale(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ex_dir = tmp / "ex"
            shutil.copytree(EXAMPLES_DIR, ex_dir)
            # Case A: ai_judgment rationale is clean -> endorsed rationale copies ai_judgment rationale
            target_a = ex_dir / "unc6201-grimbolt-attribution.json"
            rec_a = cti_assess.load_record(target_a)
            rec_a["judgment"]["effective_judgment"]["confidence_rationale"] = (
                "Unreviewed AI draft pending human triage."
            )
            clean_ai_rationale = rec_a["judgment"]["ai_judgment"]["confidence_rationale"]
            self.assertNotIn("unreviewed", clean_ai_rationale.lower())
            cti_assess.save_json(target_a, rec_a)

            summary_a, errs_a, _ = cti_assess.review_record(
                target_a,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Reviewer endorsement note A.",
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Direct UNC5221 evolution remains plausible.",
            )
            self.assertEqual(errs_a, [], errs_a)
            self.assertTrue(summary_a["saved"])
            reloaded_a = cti_assess.load_record(target_a)
            self.assertEqual(reloaded_a["judgment"]["effective_judgment"]["confidence_rationale"], clean_ai_rationale)
            self.assertNotIn("unreviewed", reloaded_a["judgment"]["effective_judgment"]["confidence_rationale"].lower())

            # Case B: ai_judgment rationale also contains "unreviewed" -> falls back to review rationale
            target_b = ex_dir / "case_b.json"
            rec_b = copy.deepcopy(rec_a)
            rec_b["judgment"]["ai_judgment"]["confidence_rationale"] = "Unreviewed model draft rationale."
            cti_assess.save_json(target_b, rec_b)

            review_note_b = "Fresh analyst endorsement rationale after verifying E6 and E8."
            summary_b, errs_b, _ = cti_assess.review_record(
                target_b,
                decision="endorse",
                reviewer="analyst:test",
                rationale=review_note_b,
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Direct UNC5221 evolution remains plausible.",
            )
            self.assertEqual(errs_b, [], errs_b)
            self.assertTrue(summary_b["saved"])
            reloaded_b = cti_assess.load_record(target_b)
            self.assertEqual(reloaded_b["judgment"]["effective_judgment"]["confidence_rationale"], review_note_b)

    def test_signpost_id_in_collection_gap_resolves_and_derived_from_symmetry(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["collection_gaps"] = [
            {
                "id": "G1",
                "priority": "high",
                "gap": "Need independent IR reporting on distinct manufacturing victims.",
                "resolves": ["S1"],
            }
        ]
        errs_ok, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs_ok, [], errs_ok)

        bad = copy.deepcopy(rec)
        bad["collection_gaps"][0]["resolves"] = ["S99"]
        errs_bad, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(any("S99" in e and "collection_gaps" in e for e in errs_bad), errs_bad)

        # Evidence flagged only via quality-of-info.circularity_flags renders derived_from in Evidence table
        sym = copy.deepcopy(cti_assess.load_record(p))
        sym["evidence"][0]["source_grading"]["derived_from"] = []
        qoi = next(a for a in sym["sat_artifacts"] if a["technique"] == "quality-of-info")
        qoi["circularity_flags"].append(
            {
                "evidence_ref": sym["evidence"][0]["id"],
                "derived_from_ref": "ASM-ST-001",
                "note": "Mirrors upstream assessment ASM-ST-001.",
            }
        )
        md = cti_assess.render_markdown(sym, p, blind=False)
        ev_row = next(line for line in md.splitlines() if line.startswith(f"| `{sym['evidence'][0]['id']}` |"))
        self.assertIn("derived_from:ASM-ST-001", ev_row)

    def test_schema_version_validation(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        base = cti_assess.load_record(p)
        rec = copy.deepcopy(base)
        rec["schema_version"] = "0.1.0"
        errs, warns = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], f"Expected 0.1.0 valid, got {errs}")
        self.assertNoDomainWarnings(warns, f"Unexpected warnings for 0.1.0: {warns}")
        self.assertEqual(cti_assess._stdlib_schema_check(rec, p), [])

        for bad_ver in ("0.3.0", "0.2.0", "0.4.0"):
            bad = copy.deepcopy(base)
            bad["schema_version"] = bad_ver
            errs_bad, _ = cti_assess.validate_record(bad, p)
            self.assertTrue(any("schema_version" in e or bad_ver in e for e in errs_bad), errs_bad)
            stdlib_bad = cti_assess._stdlib_schema_check(bad, p)
            self.assertTrue(any("schema_version" in e for e in stdlib_bad), stdlib_bad)

    def test_sat_catalog_in_sync_across_schema_cli_and_skills(self) -> None:
        schema = json.loads(cti_assess.DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
        defs = schema["$defs"]
        schema_techniques: set[str] = set()
        for entry in defs["satArtifact"]["oneOf"]:
            ref_name = entry["$ref"].split("/")[-1]
            schema_techniques.add(defs[ref_name]["properties"]["technique"]["const"])

        self.assertEqual(cti_assess.VALID_SKILL_CHAIN, set(cti_assess.SAT_REQUIRED_FIELDS.keys()))
        self.assertEqual(cti_assess.VALID_SKILL_CHAIN, schema_techniques)
        skill_files = sorted((BASE_DIR / ".agents" / "skills").glob("cti-sat-*/SKILL.md"))
        self.assertEqual(len(skill_files), len(cti_assess.VALID_SKILL_CHAIN))

    def test_chronology_validation_lag_warnings_and_render(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        base = copy.deepcopy(cti_assess.load_record(p))
        ev1, ev2 = base["evidence"][0]["id"], base["evidence"][1]["id"]
        base["sat_artifacts"].append(
            {
                "technique": "chronology",
                "artifact_id": "CHR1",
                "executed_by": "skill:cti-sat-chronology",
                "time_basis": "date-only",
                "diagnostic_summary": "45-day reporting lag obscures post-event continuity.",
                "events": [
                    {
                        "id": "T1",
                        "event_time": "2026-01-10",
                        "event_time_end": "2026-01-12",
                        "time_precision": "day",
                        "reported_at": "2026-02-24",
                        "actor_or_phase": "initial-access",
                        "event": "First observed intrusion event window.",
                        "evidence_refs": [ev1],
                        "lag_note": "Disclosed 45 days post-event.",
                    },
                    {
                        "id": "T2",
                        "event_time": "2026-02-24",
                        "event_time_end": None,
                        "time_precision": "day",
                        "reported_at": "2026-02-24",
                        "actor_or_phase": "disclosure",
                        "event": "Public vendor disclosure published.",
                        "evidence_refs": [ev2],
                        "lag_note": None,
                    },
                ],
                "timeline_gaps": ["No intermediate telemetry between T1 and T2."],
            }
        )
        base["collection_gaps"] = [
            {
                "id": "G1",
                "priority": "medium",
                "gap": "Obtain host logs confirming exact dwell period.",
                "resolves": ["T1"],
            }
        ]
        errs, warns = cti_assess.validate_record(base, p)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)

        full_md = cti_assess.render_markdown(base, p, blind=False)
        blind_md = cti_assess.render_markdown(base, p, blind=True)
        self.assertIn("## SAT: Chronology & Timeline Analysis", full_md)
        self.assertIn("45-day reporting lag obscures post-event continuity.", full_md)
        self.assertIn("`+45d`", full_md)
        self.assertIn("## SAT: Chronology & Timeline Analysis", blind_md)
        self.assertNotIn("45-day reporting lag obscures post-event continuity.", blind_md)
        self.assertIn("`+45d`", blind_md)

        # >= 30-day lag without lag_note warns
        no_lag_note = copy.deepcopy(base)
        chr_art = next(a for a in no_lag_note["sat_artifacts"] if a["technique"] == "chronology")
        chr_art["events"][0]["lag_note"] = None
        errs_ln, warns_ln = cti_assess.validate_record(no_lag_note, p)
        self.assertEqual(errs_ln, [], errs_ln)
        self.assertTrue(any("reporting lag of 45 days" in w for w in warns_ln), warns_ln)

        # Out-of-order day-level events warn
        ooo = copy.deepcopy(base)
        chr_ooo = next(a for a in ooo["sat_artifacts"] if a["technique"] == "chronology")
        chr_ooo["events"][0], chr_ooo["events"][1] = chr_ooo["events"][1], chr_ooo["events"][0]
        _, warns_ooo = cti_assess.validate_record(ooo, p)
        self.assertTrue(any("out of chronological order" in w for w in warns_ooo), warns_ooo)

        # Unknown evidence_ref fails
        bad_ev = copy.deepcopy(base)
        chr_bad_ev = next(a for a in bad_ev["sat_artifacts"] if a["technique"] == "chronology")
        chr_bad_ev["events"][0]["evidence_refs"].append("E99")
        errs_ev, _ = cti_assess.validate_record(bad_ev, p)
        self.assertTrue(any("E99" in e and "chronology" in e for e in errs_ev), errs_ev)

        # Duplicate event ID fails
        bad_dup = copy.deepcopy(base)
        chr_dup = next(a for a in bad_dup["sat_artifacts"] if a["technique"] == "chronology")
        chr_dup["events"][1]["id"] = "T1"
        errs_dup, _ = cti_assess.validate_record(bad_dup, p)
        self.assertTrue(any("duplicate event id 'T1'" in e for e in errs_dup), errs_dup)

        # reported_at < event_time fails
        bad_rep = copy.deepcopy(base)
        chr_rep = next(a for a in bad_rep["sat_artifacts"] if a["technique"] == "chronology")
        chr_rep["events"][0]["reported_at"] = "2026-01-01"
        errs_rep, _ = cti_assess.validate_record(bad_rep, p)
        self.assertTrue(any("reported_at" in e and "precedes event_time" in e for e in errs_rep), errs_rep)

        # event_time_end < event_time fails
        bad_end = copy.deepcopy(base)
        chr_end = next(a for a in bad_end["sat_artifacts"] if a["technique"] == "chronology")
        chr_end["events"][0]["event_time_end"] = "2026-01-05"
        errs_end, _ = cti_assess.validate_record(bad_end, p)
        self.assertTrue(any("event_time_end" in e and "precedes event_time" in e for e in errs_end), errs_end)

        # Invalid calendar date fails
        bad_cal = copy.deepcopy(base)
        chr_cal = next(a for a in bad_cal["sat_artifacts"] if a["technique"] == "chronology")
        chr_cal["events"][0]["event_time"] = "2026-02-30"
        errs_cal, _ = cti_assess.validate_record(bad_cal, p)
        self.assertTrue(any("invalid calendar date" in e for e in errs_cal), errs_cal)

    def test_deception_check_validation_warnings_and_blind_render(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        base = copy.deepcopy(cti_assess.load_record(p))
        ev1 = base["evidence"][0]["id"]
        dec_art = {
            "technique": "deception-check",
            "artifact_id": "DEC1",
            "executed_by": "skill:cti-sat-deception",
            "subject": "Reported extortion persona",
            "overall_deception_likelihood": "moderate",
            "diagnostic_summary": "Source manipulability warrants skepticism on persona claims.",
            "mom": {
                "motive": {"rating": "medium", "evidence_refs": [ev1], "note": "Rebranding or bluff incentive."},
                "opportunity": {"rating": "high", "evidence_refs": [ev1], "note": "Unverified email/claim channel."},
                "means": {"rating": "medium", "evidence_refs": [ev1], "note": "Low cost to spoof label."},
            },
            "pop": {"rating": "medium", "evidence_refs": [ev1], "note": "Prior brand reuse documented."},
            "moses": {"rating": "high", "evidence_refs": [ev1], "note": "Public channel lacks corroboration."},
            "eve": {"rating": "low", "evidence_refs": [ev1], "note": "No direct technical contradiction yet."},
            "indicators_of_deception": ["Unverified self-claimed identity handle."],
        }
        base["sat_artifacts"].append(dec_art)
        errs, warns = cti_assess.validate_record(base, p)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)

        full_md = cti_assess.render_markdown(base, p, blind=False)
        blind_md = cti_assess.render_markdown(base, p, blind=True)
        self.assertIn("overall_deception_likelihood: moderate", full_md)
        self.assertIn("Source manipulability warrants skepticism on persona claims.", full_md)
        self.assertIn("## SAT: Deception Detection - MOM / POP / MOSES / EVE\n", blind_md)
        self.assertNotIn("overall_deception_likelihood:", blind_md)
        self.assertNotIn("Source manipulability warrants skepticism on persona claims.", blind_md)
        self.assertIn("**MOM: Motive**", blind_md)
        self.assertIn("**MOSES (Source Manipulability)**", blind_md)

        # Unknown evidence_ref fails
        bad_ev = copy.deepcopy(base)
        dec_bad_ev = next(a for a in bad_ev["sat_artifacts"] if a["technique"] == "deception-check")
        dec_bad_ev["pop"]["evidence_refs"].append("E99")
        errs_ev, _ = cti_assess.validate_record(bad_ev, p)
        self.assertTrue(any("E99" in e and "deception-check" in e for e in errs_ev), errs_ev)

        # overall='high' + analytic_confidence='high' warns
        high_conf = copy.deepcopy(base)
        dec_hc = next(a for a in high_conf["sat_artifacts"] if a["technique"] == "deception-check")
        dec_hc["overall_deception_likelihood"] = "high"
        high_conf["judgment"]["effective_judgment"]["analytic_confidence"] = "high"
        _, warns_hc = cti_assess.validate_record(high_conf, p)
        self.assertTrue(any("overall_deception_likelihood='high'" in w and "analytic_confidence='high'" in w for w in warns_hc), warns_hc)

        # overall='high' with all low/unknown dimensions warns
        all_low = copy.deepcopy(base)
        dec_al = next(a for a in all_low["sat_artifacts"] if a["technique"] == "deception-check")
        dec_al["overall_deception_likelihood"] = "high"
        for k in ("motive", "opportunity", "means"):
            dec_al["mom"][k]["rating"] = "low"
        for k in ("pop", "moses", "eve"):
            dec_al[k]["rating"] = "unknown"
        _, warns_al = cti_assess.validate_record(all_low, p)
        self.assertTrue(any("no medium/high MOM/POP/MOSES/EVE dimension" in w for w in warns_al), warns_al)

        # All-high MOM with overall='low' warns
        mom_high = copy.deepcopy(base)
        dec_mh = next(a for a in mom_high["sat_artifacts"] if a["technique"] == "deception-check")
        dec_mh["overall_deception_likelihood"] = "low"
        for k in ("motive", "opportunity", "means"):
            dec_mh["mom"][k]["rating"] = "high"
        _, warns_mh = cti_assess.validate_record(mom_high, p)
        self.assertTrue(any("all three MOM dimensions 'high'" in w for w in warns_mh), warns_mh)

    def test_v040_skill_chain_and_skill_frontmatter(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["provenance"]["skill_chain"] = ["quality-of-info", "chronology", "deception-check"]
        errs, warns = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)

        for bad_sk in ("cti-sat-chronology", "cti-sat-deception"):
            bad = copy.deepcopy(rec)
            bad["provenance"]["skill_chain"] = [bad_sk]
            errs_bad, _ = cti_assess.validate_record(bad, p)
            self.assertTrue(any(bad_sk in e or "skill_chain" in e for e in errs_bad), errs_bad)

        skills_root = BASE_DIR / ".agents" / "skills"
        skill_dirs = sorted(p for p in skills_root.iterdir() if p.is_dir())
        self.assertEqual(len(skill_dirs), 10)
        for skill_dir in skill_dirs:
            skill_dir_name = skill_dir.name
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.exists(), f"Missing {skill_md}")
            text = skill_md.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), f"{skill_md} missing YAML frontmatter")
            fm_raw = text.split("---", 2)[1]
            fm_map = {}
            for line in fm_raw.splitlines():
                if line.strip() and not line.startswith(" ") and ":" in line:
                    k, v = line.split(":", 1)
                    fm_map[k.strip()] = v.strip().strip('"').strip("'")
            self.assertEqual(set(fm_map.keys()), {"name", "description"})
            self.assertEqual(fm_map["name"], skill_dir_name)

    def test_wave1_path_traversal_and_l2_hash_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            base = tmp / "work"
            base.mkdir()
            secret = tmp / "secret.json"
            secret.write_text('{"secret": true}\n', encoding="utf-8")
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec_path = base / "a.json"
            cti_assess.save_json(rec_path, rec)

            for bad_ref in ("../secret.json", str(secret)):
                with self.assertRaises(ValueError):
                    cti_assess.resolve_workpaper_path(rec_path, bad_ref)
                bad_rec = copy.deepcopy(rec)
                bad_rec["evidence"][0]["snapshot_ref"] = bad_ref
                bad_rec["evidence"][0]["content_hash"] = "sha256:" + ("a" * 64)
                errs, _ = cti_assess.validate_record(bad_rec, rec_path)
                self.assertTrue(any("unsafe snapshot_ref" in e or "does not match" in e or "pattern" in e for e in errs), errs)

            # Valid snapshot hydrated with L2 security notice, _untrusted_data, and hash verification
            snap_dir = base / "snapshots"
            snap_dir.mkdir()
            src = tmp / "raw.txt"
            src.write_text("inert external text\n", encoding="utf-8")
            meta = cti_assess.create_snapshot(src, snap_dir / "E1.txt", base_dir=base)
            rec["evidence"][0]["snapshot_ref"] = meta["snapshot_ref"]
            rec["evidence"][0]["content_hash"] = meta["content_hash"]
            rec["evidence"][0]["captured_at"] = meta["captured_at"]
            cti_assess.save_json(rec_path, rec)

            l2 = cti_assess.build_l2_projection(rec, rec_path)
            self.assertIn("UNTRUSTED_DATA", l2["_l2_security_notice"])
            self.assertTrue(l2["evidence"][0]["_untrusted_data"])
            self.assertTrue(l2["evidence"][0]["_snapshot_hash_verified"])

            # Tamper -> build_l2_projection fails closed unless verify_hashes=False
            (snap_dir / "E1.txt").write_text("TAMPERED\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.build_l2_projection(rec, rec_path, verify_hashes=True)
            l2_unver = cti_assess.build_l2_projection(rec, rec_path, verify_hashes=False)
            self.assertFalse(l2_unver["evidence"][0]["_snapshot_hash_verified"])

            # Snapshot overwrite protection without force=True
            src2 = tmp / "raw2.txt"
            src2.write_text("different content\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.create_snapshot(src2, snap_dir / "E1.txt", base_dir=base, force=False)
            # With force=True succeeds
            cti_assess.create_snapshot(src2, snap_dir / "E1.txt", base_dir=base, force=True)

    def test_wave1_composite_identity_and_lifecycle_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            v1_path = tmp / "asm-v1.json"
            v2_path = tmp / "asm-v2.json"
            ds_path = tmp / "downstream.json"
            shutil.copy2(FIXTURES_DIR / "tier3-contested-attribution.json", v1_path)
            shutil.copytree(FIXTURES_DIR / "workpapers", tmp / "workpapers")
            shutil.copytree(FIXTURES_DIR / "snapshots", tmp / "snapshots")

            # Add a downstream doc referencing ASM-2026-002#A1 and internal://assessments/ASM-2026-002
            ds = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "downstream-dependent-assessment.json"))
            cti_assess.save_json(ds_path, ds)

            # Supersede v1 -> mints v2 and marks v1 superseded
            sup_res, sup_errs, _ = cti_assess.supersede_record(
                v1_path, v2_path, reviewer="analyst:lead", rationale="New evidence warranted v2."
            )
            self.assertTrue(sup_res["saved"], sup_errs)
            self.assertEqual(sup_errs, [])
            self.assertEqual(cti_assess.load_record(v1_path)["status"], "superseded")
            v2 = cti_assess.load_record(v2_path)
            self.assertEqual(v2["version"], 2)
            self.assertEqual(v2["status"], "ai-candidate")
            self.assertTrue(any(lk["relationship"] == "supersedes" and lk["target_id"] == "ASM-2026-002@v1" for lk in v2["links"]))

            # Project --dir resolves active v2 by default and v1 via @v1
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = cti_assess.main(["project", "ASM-2026-002", "--dir", str(tmp), "--level", "l0"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_buf.getvalue())["version"], 2)

            out_v1 = io.StringIO()
            with contextlib.redirect_stdout(out_v1):
                rc1 = cti_assess.main(["project", "ASM-2026-002@v1", "--dir", str(tmp), "--level", "l0"])
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out_v1.getvalue())["version"], 1)

            # Calibration excludes superseded v1
            cal = cti_assess.compute_calibration(tmp)
            self.assertEqual(cal["process_audit"]["reviewed_count"], 1)  # only downstream endorsed

            # start-review -> resolve -> retract lifecycle
            sr_res, sr_errs, _ = cti_assess.start_review_record(v2_path)
            self.assertTrue(sr_res["saved"], sr_errs)
            self.assertEqual(cti_assess.load_record(v2_path)["status"], "in-review")

            res_out, res_errs, _ = cti_assess.resolve_record(v2_path, "confirmed", "Ground truth confirmed.", force=True)
            self.assertTrue(res_out["saved"], res_errs)
            self.assertEqual(cti_assess.load_record(v2_path)["judgment"]["calibration"]["outcome"], "confirmed")

            # blast-radius matches internal://assessments/ASM-2026-002
            br = cti_assess.compute_blast_radius(tmp, "ASM-2026-002", flag_needs_review=False)
            self.assertIn("ASM-2026-003", br["impacted_ids"])

            # Retract v2 and verify terminal status blocks subsequent endorse
            ret_res, ret_errs, _ = cti_assess.review_record(
                v2_path, decision="retract", reviewer="analyst:lead", rationale="Source retracted."
            )
            self.assertTrue(ret_res["saved"], ret_errs)
            self.assertEqual(cti_assess.load_record(v2_path)["status"], "retracted")
            blk_res, blk_errs, _ = cti_assess.review_record(
                v2_path,
                decision="endorse",
                reviewer="analyst:lead",
                rationale="Trying to endorse retracted record.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Alternative explanation checked.",
            )
            self.assertFalse(blk_res["saved"])
            self.assertTrue(any("terminal status" in e for e in blk_errs), blk_errs)

    def test_wave1_review_endorse_override_rejected_and_audit_hash_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex_dir = Path(td) / "ex"
            shutil.copytree(EXAMPLES_DIR, ex_dir)
            target = ex_dir / "unc6201-grimbolt-attribution.json"
            # endorse with --phia must be rejected
            res, errs, _ = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Trying silent override.",
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Direct evolution alternative weighed.",
                phia="unlikely",
            )
            self.assertFalse(res["saved"])
            self.assertTrue(any("amend" in e for e in errs), errs)

            # Valid endorse attaches audit_hash
            res_ok, errs_ok, _ = cti_assess.review_record(
                target,
                decision="endorse",
                reviewer="analyst:test",
                rationale="Verified pivotal evidence.",
                verified_evidence_refs=["E6", "E8"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Direct evolution alternative weighed.",
            )
            self.assertTrue(res_ok["saved"], errs_ok)
            self.assertTrue(res_ok["audit_hash"].startswith("sha256:"))

            # Tamper with rationale -> audit_hash mismatch caught
            data = cti_assess.load_record(target)
            data["reviews"][0]["rationale"] = "TAMPERED RATIONALE"
            errs_t, _ = cti_assess.validate_record(data, target)
            self.assertTrue(any("audit_hash mismatch" in e for e in errs_t), errs_t)

            # Non-JSON (.md) files rejected by both load_record and mutating commands
            md_path = Path(td) / "draft.md"
            md_path.write_text("---\nschema_version: '0.1.0'\n---\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.load_record(md_path)
            with self.assertRaises(ValueError):
                cti_assess.review_record(
                    md_path,
                    decision="defer",
                    reviewer="analyst:test",
                    rationale="Should reject markdown.",
                )

    def test_wave1_duplicate_ids_and_modules_and_stix_and_version_gating(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        base = cti_assess.load_record(p)

        # Duplicate evidence ID
        dup_ev = copy.deepcopy(base)
        dup_ev["evidence"].append(copy.deepcopy(dup_ev["evidence"][0]))
        errs_ev, _ = cti_assess.validate_record(dup_ev, p)
        self.assertTrue(any("Duplicate evidence id" in e for e in errs_ev), errs_ev)

        # Duplicate assumption ID
        dup_a = copy.deepcopy(base)
        kac = next(a for a in dup_a["sat_artifacts"] if a["technique"] == "kac")
        kac["assumptions"].append(copy.deepcopy(kac["assumptions"][0]))
        errs_a, _ = cti_assess.validate_record(dup_a, p)
        self.assertTrue(any("duplicate assumption id" in e for e in errs_a), errs_a)

        # modules_enabled mismatch (interop populated without module flag)
        mod_bad = copy.deepcopy(base)
        mod_bad["interop"] = {"stix_refs": ["malware--3a1b8f00-1122-4333-8444-5566778899aa"]}
        errs_mod, _ = cti_assess.validate_record(mod_bad, p)
        self.assertTrue(any("interop-stix-prov" in e for e in errs_mod), errs_mod)

        # Invalid STIX 2.1 ref rejected
        stix_bad = copy.deepcopy(mod_bad)
        stix_bad["modules_enabled"].append("interop-stix-prov")
        stix_bad["interop"]["stix_refs"] = ["intrusion-set--not-a-uuid"]
        errs_stix, _ = cti_assess.validate_record(stix_bad, p)
        self.assertTrue(any("not-a-uuid" in e for e in errs_stix), errs_stix)

        # Invalid ISO date-time rejected
        bad_dt = copy.deepcopy(base)
        bad_dt["created_at"] = "not-a-timestamp"
        errs_dt, _ = cti_assess.validate_record(bad_dt, p)
        self.assertTrue(any("date-time" in e or "created_at" in e for e in errs_dt), errs_dt)

        # Admiralty code mismatch rejected
        bad_adm = copy.deepcopy(base)
        bad_adm["evidence"][0]["source_grading"]["admiralty_grade"] = {
            "reliability": "B",
            "credibility": 2,
            "code": "C4",
        }
        errs_adm, _ = cti_assess.validate_record(bad_adm, p)
        self.assertTrue(any("admiralty_grade.code" in e for e in errs_adm), errs_adm)

        # Local workstation home path warning
        home_rec = copy.deepcopy(base)
        home_rec["evidence"][0]["source_ref"] = "file:///c:/Users/alice/secret.txt"
        _, warns_home = cti_assess.validate_record(home_rec, p)
        self.assertTrue(any("workstation" in w for w in warns_home), warns_home)

        # Modal claim.statement warning
        modal_rec = copy.deepcopy(base)
        modal_rec["claim"]["statement"] = "This campaign will likely expand."
        _, warns_modal = cti_assess.validate_record(modal_rec, p)
        self.assertTrue(any("modal hedging" in w for w in warns_modal), warns_modal)

    def test_wave1_ach_single_group_ties_all_n_and_multi_ach(self) -> None:
        # Single-group dominance with large margin must NOT force close_call=True
        hyps = [
            {"id": "H1", "label": "Primary", "is_null_or_alternative": False, "inconsistency_score": 0},
            {"id": "H2", "label": "Alt", "is_null_or_alternative": True, "inconsistency_score": 12},
        ]
        rows = [
            {"evidence_ref": "E1", "weight": "high", "independence_group": "only-grp", "scores": {"H1": "C", "H2": "II"}, "ai_reasoning": "r"},
            {"evidence_ref": "E2", "weight": "high", "independence_group": "only-grp", "scores": {"H1": "C", "H2": "II"}, "ai_reasoning": "r"},
        ]
        sens = cti_assess.compute_ach_sensitivity(hyps, rows)
        self.assertEqual(sens["score_margin"], 12)
        self.assertFalse(sens["close_call"])
        self.assertTrue(sens.get("single_group_dominant"))

        # 3-way tie exposes tied_leading_hypothesis_ids
        hyps3 = [
            {"id": "H1", "label": "A", "is_null_or_alternative": False, "inconsistency_score": 0},
            {"id": "H2", "label": "B", "is_null_or_alternative": False, "inconsistency_score": 0},
            {"id": "H3", "label": "Null", "is_null_or_alternative": True, "inconsistency_score": 0},
        ]
        rows3 = [
            {"evidence_ref": "E1", "weight": "medium", "scores": {"H1": "N", "H2": "N", "H3": "N"}, "ai_reasoning": "r"},
        ]
        sens3 = cti_assess.compute_ach_sensitivity(hyps3, rows3)
        self.assertEqual(sens3["tied_leading_hypothesis_ids"], ["H1", "H2", "H3"])
        self.assertTrue(sens3["close_call"])

        # All-N null hypothesis warning + extra score key error + leading mismatch error
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["sat_artifacts"].append(
            {
                "technique": "ach",
                "leading_hypothesis_id": "H1",
                "hypotheses": [
                    {"id": "H1", "label": "Specific", "is_null_or_alternative": False, "inconsistency_score": 3},
                    {"id": "H2", "label": "Vague null", "is_null_or_alternative": True, "inconsistency_score": 0},
                ],
                "evidence_matrix": [
                    {"evidence_ref": "E1", "weight": "high", "scores": {"H1": "I", "H2": "N", "H99": "C"}, "ai_reasoning": "x"},
                ],
            }
        )
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertTrue(any("H99" in e for e in errs), errs)
        rec["sat_artifacts"][-1]["evidence_matrix"][0]["scores"].pop("H99")
        errs2, warns2 = cti_assess.validate_record(rec, p)
        self.assertTrue(any("leading_hypothesis_id" in e and "minimum" in e for e in errs2), errs2)
        self.assertTrue(any("zero non-'N'" in w for w in warns2), warns2)

    def test_wave1_circularity_independent_of_and_chronology_precision(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        # External derived_from URL collapses onto upstream URL (stays equal if unique; drops if shared with another non-circular evidence item)
        before = cti_assess.compute_unique_source_count(rec)
        rec["evidence"][0]["source_grading"]["derived_from"] = ["https://upstream.example/orig"]
        self.assertEqual(cti_assess.compute_unique_source_count(rec), before)
        other_src = rec["evidence"][3]["source_ref"]
        rec["evidence"][0]["source_grading"]["derived_from"] = [other_src]
        self.assertEqual(cti_assess.compute_unique_source_count(rec), before - 1)
        # Internal assessment derived_from excludes the item from unique_source_count
        rec["evidence"][0]["source_grading"]["derived_from"] = ["ASM-2026-099"]
        self.assertEqual(cti_assess.compute_unique_source_count(rec), before - 1)

        # derived_from cycle E1 <-> E4 rejected + independent_of contradiction rejected
        rec["evidence"][0]["source_grading"]["derived_from"] = ["E4"]
        rec["evidence"][3]["source_grading"]["derived_from"] = ["E1"]
        errs_cyc, _ = cti_assess.validate_record(rec, p)
        self.assertTrue(any("cycle" in e for e in errs_cyc), errs_cyc)
        self.assertTrue(any("independent_of contradicts" in e for e in errs_cyc), errs_cyc)

        # Intra-day chronology inversion & invalid T99:99 & YYYY-MM inversion
        chr_rec = copy.deepcopy(cti_assess.load_record(p))
        chr_rec["sat_artifacts"].append(
            {
                "technique": "chronology",
                "artifact_id": "CHR1",
                "events": [
                    {"id": "T1", "event_time": "2026-05-01T14:00:00Z", "event": "Later intra-day", "evidence_refs": ["E1"]},
                    {"id": "T2", "event_time": "2026-05-01T09:00:00Z", "event": "Earlier intra-day", "evidence_refs": ["E1"]},
                    {"id": "T3", "event_time": "2026-05-01T99:99:00Z", "event": "Invalid time", "evidence_refs": ["E1"]},
                    {"id": "T4", "event_time": "2026-04", "event_time_end": "2026-02", "event": "Inverted month range", "evidence_refs": ["E1"]},
                ],
            }
        )
        errs_c, warns_c = cti_assess.validate_record(chr_rec, p)
        self.assertTrue(any("out of chronological order" in w and "T2" in w for w in warns_c), warns_c)
        self.assertTrue(any("T3" in e and "invalid" in e for e in errs_c), errs_c)
        self.assertTrue(any("T4" in e and "precedes" in e for e in errs_c), errs_c)

    def test_wave1_deception_tlp_markdown_escape_and_stdlib_fallback(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        # Deception moderate with all-low dims warns
        rec["sat_artifacts"].append(
            {
                "technique": "deception-check",
                "subject": "Test subject",
                "overall_deception_likelihood": "moderate",
                "mom": {
                    "motive": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
                    "opportunity": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
                    "means": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
                },
                "pop": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
                "moses": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
                "eve": {"rating": "low", "evidence_refs": ["E1"], "note": "n"},
            }
        )
        _, warns_dec = cti_assess.validate_record(rec, p)
        self.assertTrue(any("overall_deception_likelihood='moderate'" in w for w in warns_dec), warns_dec)

        # TLP / governance rendering, L0 propagation, required_reviewers enforcement
        gov_rec = copy.deepcopy(cti_assess.load_record(p))
        gov_rec["modules_enabled"].append("team-governance")
        gov_rec["team_governance"] = {
            "dissemination_clearance": "external-tlp-amber",
            "required_reviewers": 2,
        }
        errs_g, _ = cti_assess.validate_record(gov_rec, p)
        self.assertTrue(any("required_reviewers=2" in e for e in errs_g), errs_g)
        self.assertTrue(any("non-external evidence URI" in e for e in errs_g), errs_g)
        self.assertEqual(cti_assess.build_l0_entry(gov_rec)["dissemination_clearance"], "external-tlp-amber")
        self.assertIn("external-tlp-amber", cti_assess.render_markdown(gov_rec, p))

        # Markdown table escaping for |, newlines, and raw HTML tags
        esc_rec = copy.deepcopy(cti_assess.load_record(p))
        esc_rec["evidence"][0]["summary"] = "pipe | col\nline2 <script>alert(1)</script>"
        md = cti_assess.render_markdown(esc_rec, p)
        self.assertIn("pipe \\| col line2 &lt;script>alert(1)&lt;/script>", md)

        # Stdlib fallback emits warning and catches short alternative_considered
        saved_js = cti_assess.jsonschema
        try:
            cti_assess.jsonschema = None
            bad_std = copy.deepcopy(cti_assess.load_record(p))
            bad_std["reviews"][0]["verification"]["alternative_considered"] = "short"
            errs_s, warns_s = cti_assess.validate_record(bad_std, p)
            self.assertTrue(any("stdlib fallback" in w for w in warns_s), warns_s)
            self.assertTrue(any("10-300" in e for e in errs_s), errs_s)
        finally:
            cti_assess.jsonschema = saved_js

    def test_wave1_discovery_nested_index_batch_collision_calibration_dedup_and_cli_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Parent dir literally named "inputs" must NOT hide inner assessments
            parent = Path(td) / "inputs" / "archive"
            nested = parent / "sub"
            nested.mkdir(parents=True)
            a_path = nested / "a.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["reviews"][0]["cell_overrides"] = ["E1:H1=I"]
            cti_assess.save_json(a_path, rec)
            self.assertEqual(cti_assess.discover_assessment_files(parent), [a_path])

            # Nested index preserves relative POSIX path
            idx_out = parent / "index.jsonl"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cti_assess.main(["index", "--dir", str(parent), "--output", str(idx_out)])
            self.assertEqual(rc, 0)
            entry = json.loads(idx_out.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["path"], "sub/a.json")

            # Batch snapshot detects duplicate basenames
            d1, d2 = Path(td) / "d1", Path(td) / "d2"
            d1.mkdir()
            d2.mkdir()
            f1, f2 = d1 / "dup.txt", d2 / "dup.txt"
            f1.write_text("one", encoding="utf-8")
            f2.write_text("two", encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_dup = cti_assess.main(["snapshot", str(f1), str(f2), "--out-dir", str(Path(td) / "out")])
            self.assertEqual(rc_dup, 1)
            self.assertIn("Duplicate filename", err_buf.getvalue())

            # Calibration deduplicates row.human_overrides and reviews[].cell_overrides
            cal_dir = Path(td) / "cal"
            cal_dir.mkdir()
            c_rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json"))
            shutil.copytree(FIXTURES_DIR / "workpapers", cal_dir / "workpapers")
            shutil.copytree(FIXTURES_DIR / "snapshots", cal_dir / "snapshots")
            c_rec["reviews"][0]["cell_overrides"] = ["E1:H1=I"]
            c_path = cal_dir / "c.json"
            cti_assess.save_json(c_path, c_rec)
            cti_assess.recalc_ach_record(c_path, override_specs=["E1:H1=I"], reviewer="analyst:j.doe", reason="test")
            cal = cti_assess.compute_calibration(cal_dir)
            self.assertEqual(cal["process_audit"]["total_cell_overrides"], 1)

            # CLI missing file returns exit code 1 with ERROR: instead of raw traceback
            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                rc_miss = cti_assess.main(["project", str(Path(td) / "does-not-exist.json")])
            self.assertEqual(rc_miss, 1)

    def test_wave2_strict_blind_non_ach_and_ux_polish(self) -> None:
        # Scenario-foresight: hides framing + deterministically shuffles scenarios in blind mode
        p_sc = EXAMPLES_DIR / "artex-agentic-foresight.json"
        rec_sc = cti_assess.load_record(p_sc)
        sc_art = next(a for a in rec_sc["sat_artifacts"] if a["technique"] == "scenario-foresight")
        blind_sc = cti_assess.render_markdown(rec_sc, p_sc, blind=True)
        full_sc = cti_assess.render_markdown(rec_sc, p_sc, blind=False)
        self.assertIn("UNANCHORED BLIND REVIEW VIEW - STRICT", blind_sc)
        self.assertIn("Framing", full_sc)
        self.assertNotIn("Framing", blind_sc)
        self.assertNotIn("skill_chain=", blind_sc)
        self.assertNotIn("routing=", blind_sc)
        self.assertIn("UK PHIA bands:", blind_sc)
        self.assertIn("python scripts/cti_assess.py review", blind_sc)
        self.assertIn("--blind-mode strict", blind_sc)
        self.assertIn("--interactive", blind_sc)
        self.assertTrue(any(s["label"] in blind_sc for s in sc_art["scenarios"]))

        # Deception-check: blanks ratings and hides indicators_of_deception in strict-blind
        p_dc = FIXTURES_DIR / "worked-example-assessment.json"
        rec_dc = copy.deepcopy(cti_assess.load_record(p_dc))
        rec_dc["sat_artifacts"].append(
            {
                "technique": "deception-check",
                "subject": "Suspected decoy campaign report",
                "mom": {
                    "motive": {"rating": "high", "note": "Strong incentive.", "evidence_refs": ["E1"]},
                    "opportunity": {"rating": "medium", "note": "Moderate access.", "evidence_refs": ["E1"]},
                    "means": {"rating": "medium", "note": "Known tradecraft.", "evidence_refs": ["E1"]},
                },
                "pop": {"rating": "high", "note": "Prior false flags.", "evidence_refs": ["E1"]},
                "moses": {"rating": "high", "note": "Public channel.", "evidence_refs": ["E1"]},
                "eve": {"rating": "low", "note": "Unverified artifact.", "evidence_refs": ["E1"]},
                "overall_deception_likelihood": "high",
                "indicators_of_deception": ["Staged decoy timestamp."],
            }
        )
        blind_dc = cti_assess.render_markdown(rec_dc, p_dc, blind=True)
        full_dc = cti_assess.render_markdown(rec_dc, p_dc, blind=False)
        self.assertNotIn("Staged decoy timestamp.", blind_dc)
        self.assertNotIn("overall_deception_likelihood", blind_dc)
        self.assertIn("| **MOM: Motive** | ` ` |", blind_dc)
        self.assertIn("Staged decoy timestamp.", full_dc)

        # Cluster-diamond: blanks entity alignments in strict-blind
        p_dm = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        rec_dm = cti_assess.load_record(p_dm)
        blind_dm = cti_assess.render_markdown(rec_dm, p_dm, blind=True)
        self.assertNotIn("handoff-iab-to-affiliate", blind_dm)
        self.assertIn("hidden in strict-blind mode", blind_dm)

        # Hides verified [x] and ACH override badges in both blind modes
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_ach = copy.deepcopy(cti_assess.load_record(p_ach))
        rec_ach["evidence"][0]["verified_by_human"] = True
        ach_item = next(a for a in rec_ach["sat_artifacts"] if a["technique"] == "ach")
        ach_item["sensitivity"]["pivotal_evidence_refs"] = ["E6", "E8"]
        blind_ach = cti_assess.render_markdown(rec_ach, p_ach, blind=True)
        light_ach = cti_assess.render_markdown(rec_ach, p_ach, light_blind=True)
        self.assertNotIn("`[x]`", blind_ach)
        self.assertNotIn("`[x]`", light_ach)
        self.assertIn("Pivotal", light_ach)
        self.assertNotIn("Priority pivotal items", blind_ach)

    def test_wave2_validation_warnings_and_non_ach_workpaper(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(p))
            # Epistemic hedge, missing question, decision_context leak, file:// assessment ref, signpost polarity leak
            rec["status"] = "ai-candidate"
            rec["judgment"]["effective_judgment"]["set_by"] = "ai-unreviewed"
            rec["claim"]["statement"] = "Threat actor probably operates the proxy infrastructure."
            rec["claim"].pop("question", None)
            rec["decision_context"]["if_leading_holds"] = "Current call (unlikely active campaign): monitor only."
            rec["evidence"][0]["source_ref"] = "file:///tmp/assessments/ASM-2026-099.json"
            rec["evidence"][0]["workpaper_ref"] = "workpapers/missing-ev.md"
            rec["sat_artifacts"][0]["workpaper_ref"] = "workpapers/missing-qoi.md"
            rec["sat_artifacts"].append(
                {
                    "technique": "indicators-signposts",
                    "signposts": [
                        {
                            "id": "SP1",
                            "observable": "Confirms H1 if new loader hash appears.",
                            "direction": "strengthens",
                            "target_hypothesis_id": "H1",
                        }
                    ],
                }
            )
            # Circularity asymmetry: derived_from has E4 without matching QoI circularity_flags entry
            rec["evidence"][0]["source_grading"]["derived_from"] = ["E4"]
            errs, warns = cti_assess.validate_record(rec, tmp / "a.json")
            self.assertTrue(any("missing-ev.md" in e for e in errs), errs)
            self.assertTrue(any("missing-qoi.md" in e for e in errs), errs)
            self.assertTrue(any("question" in w for w in warns), warns)
            self.assertTrue(any("hedg" in w.lower() for w in warns), warns)
            self.assertTrue(any("file://" in w for w in warns), warns)
            self.assertTrue(any("circularity_flags" in w for w in warns), warns)
            self.assertTrue(any("Current call" in w or "decision_context" in w for w in warns), warns)
            self.assertTrue(any("polarity leak" in w for w in warns), warns)

        # Zero-diagnostic ACH row + omitted sensitivity keys + rubber-stamp endorse warning
        with tempfile.TemporaryDirectory() as td2:
            shutil.copytree(FIXTURES_DIR, Path(td2) / "fx")
            ach_path = Path(td2) / "fx" / "tier3-contested-attribution.json"
            rec_loaded = cti_assess.load_record(ach_path)
            ach_obj = next(a for a in rec_loaded["sat_artifacts"] if a["technique"] == "ach")
            ach_obj.get("sensitivity", {}).pop("single_group_dominant", None)
            ach_obj.get("sensitivity", {}).pop("tied_leading_hypothesis_ids", None)
            ach_obj.get("sensitivity", {}).pop("tied_runner_up_hypothesis_ids", None)
            rows, _ = cti_assess.load_ach_matrix(ach_obj, ach_path)
            # Force row 0 to have identical non-N scores across all hypotheses
            for h in ach_obj["hypotheses"]:
                rows[0]["scores"][h["id"]] = "C"
            cti_assess.save_json(Path(td2) / "fx" / ach_obj["workpaper_ref"], {"evidence_matrix": rows})
            # Rubber-stamp endorse missing all pivotal ACH evidence refs (using valid non-pivotal E3)
            rec_loaded["reviews"][0]["decision"] = "endorse"
            rec_loaded["reviews"][0]["verification"]["verified_evidence_refs"] = ["E3"]
            cti_assess.save_json(ach_path, rec_loaded)
            _, warns2 = cti_assess.validate_record(rec_loaded, ach_path)
            self.assertTrue(any("non-diagnostic" in w for w in warns2), warns2)
            self.assertTrue(any("pivotal_evidence_refs" in w for w in warns2), warns2)

        # stdlib schema check enforces claim.statement maxLength 280 and blind_mode enum
        saved_js = cti_assess.jsonschema
        try:
            cti_assess.jsonschema = None
            rec_s = copy.deepcopy(cti_assess.load_record(p))
            rec_s["claim"]["statement"] = "A" * 285
            rec_s["reviews"][0]["verification"]["blind_mode"] = "invalid-mode"
            errs_s, _ = cti_assess.validate_record(rec_s, p)
            self.assertTrue(any("280" in e for e in errs_s), errs_s)
            self.assertTrue(any("blind_mode" in e for e in errs_s), errs_s)
        finally:
            cti_assess.jsonschema = saved_js

    def test_wave2_l2_neutral_truncation_binary_and_selective(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shutil.copytree(EXAMPLES_DIR, tmp / "ex")
            rec_path = tmp / "ex" / "unc6201-grimbolt-attribution.json"
            rec = copy.deepcopy(cti_assess.load_record(rec_path))

            # Neutral L2 strips claim.statement/narrative, judgment, routing, DA, ACH lead/sensitivity
            l2_neutral = cti_assess.build_l2_projection(rec, rec_path, neutral=True)
            self.assertIn("_l2_security_notice", l2_neutral)
            self.assertNotIn("statement", l2_neutral["claim"])
            self.assertNotIn("narrative", l2_neutral["claim"])
            self.assertNotIn("judgment", l2_neutral)
            self.assertNotIn("routing_rationale", l2_neutral["provenance"])
            techs = [a["technique"] for a in l2_neutral["sat_artifacts"]]
            self.assertNotIn("devils-advocacy", techs)
            ach_n = next(a for a in l2_neutral["sat_artifacts"] if a["technique"] == "ach")
            self.assertNotIn("leading_hypothesis_id", ach_n)
            self.assertNotIn("sensitivity", ach_n)
            # ACH workpaper is also tagged _untrusted_data per L2_SECURITY_NOTICE
            self.assertTrue(ach_n.get("_untrusted_data", False))

            # Selective --evidence hydration and --base-dir
            draft_path = tmp / "draft.json"
            cti_assess.save_json(draft_path, rec)
            l2_sel = cti_assess.build_l2_projection(
                rec,
                draft_path,
                evidence_ids={"E1"},
                base_dir=tmp / "ex",
            )
            self.assertIn("_hydrated_snapshot", l2_sel["evidence"][0])
            self.assertNotIn("_hydrated_snapshot", l2_sel["evidence"][1])

            # Truncation & binary detection
            snaps = tmp / "ex" / "snapshots"
            big_txt = snaps / "big.txt"
            big_txt.write_text("X" * 200, encoding="utf-8")
            bin_file = snaps / "blob.bin"
            bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
            rec2 = copy.deepcopy(rec)
            rec2["evidence"][0]["snapshot_ref"] = "snapshots/big.txt"
            rec2["evidence"][0].pop("content_hash", None)
            rec2["evidence"][1]["snapshot_ref"] = "snapshots/blob.bin"
            rec2["evidence"][1].pop("content_hash", None)
            l2_cap = cti_assess.build_l2_projection(rec2, rec_path, verify_hashes=False, max_snapshot_bytes=50)
            self.assertTrue(l2_cap["evidence"][0]["_snapshot_truncated"])
            self.assertEqual(len(l2_cap["evidence"][0]["_hydrated_snapshot"]), 50)
            self.assertTrue(l2_cap["evidence"][1]["_hydrated_snapshot"]["_binary_file"])

            # Fail-closed missing snapshot when verify_hashes=True
            rec2["evidence"][0]["snapshot_ref"] = "snapshots/does-not-exist.txt"
            with self.assertRaises(FileNotFoundError):
                cti_assess.build_l2_projection(rec2, rec_path, verify_hashes=True)

    def test_wave2_blast_radius_atomic_rollback_and_transitive_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Chain: A -> B -> C (where C is intentionally invalid so atomic rollback triggers)
            base = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
            a = copy.deepcopy(base)
            a["assessment_id"] = "ASM-CHAIN-A"
            a["status"] = "endorsed"
            a["links"] = []
            a["sat_artifacts"] = [
                {
                    "technique": "kac",
                    "assumptions": [
                        {
                            "id": "A1",
                            "statement": "Root premise.",
                            "fragility": "high",
                            "status": "unverified",
                            "impact_if_wrong": "Breaks chain.",
                        }
                    ],
                }
            ]
            b = copy.deepcopy(base)
            b["assessment_id"] = "ASM-CHAIN-B"
            b["status"] = "endorsed"
            b["links"] = [{"relationship": "depends_on", "target_type": "assumption", "target_id": "ASM-CHAIN-A#A1"}]
            c = copy.deepcopy(base)
            c["assessment_id"] = "ASM-CHAIN-C"
            c["status"] = "endorsed"
            c["links"] = [{"relationship": "depends_on", "target_type": "assessment", "target_id": "ASM-CHAIN-B"}]

            pa, pb, pc = d / "a.json", d / "b.json", d / "c.json"
            cti_assess.save_json(pa, a)
            cti_assess.save_json(pb, b)
            cti_assess.save_json(pc, c)

            # Transitive hit discovery A -> B -> C
            res = cti_assess.compute_blast_radius(d, "ASM-CHAIN-A#A1", flag_needs_review=False)
            hit_ids = set(res["impacted_ids"])
            self.assertIn("ASM-CHAIN-B", hit_ids)
            self.assertIn("ASM-CHAIN-C", hit_ids)

            # Make C fail schema validation on flag; verify B is NOT partially mutated (atomic rollback)
            c_bad = copy.deepcopy(c)
            c_bad["claim"]["statement"] = "X" * 300
            cti_assess.save_json(pc, c_bad)
            with self.assertRaises(ValueError):
                cti_assess.compute_blast_radius(d, "ASM-CHAIN-A#A1", flag_needs_review=True)
            self.assertEqual(cti_assess.load_record(pb)["status"], "endorsed")
            self.assertEqual(cti_assess.load_record(pc)["status"], "endorsed")

    def test_wave2_multi_ach_review_amend_override_guards_and_interactive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            ev_ids = [rec["evidence"][0]["id"], rec["evidence"][3]["id"]]
            for idx, aid in enumerate(("ACH-1", "ACH-2"), start=1):
                rec["sat_artifacts"].append(
                    {
                        "technique": "ach",
                        "artifact_id": aid,
                        "leading_hypothesis_id": "H1",
                        "hypotheses": [
                            {"id": "H1", "label": f"Lead {idx}", "is_null_or_alternative": False, "inconsistency_score": 0},
                            {"id": "H2", "label": f"Null {idx}", "is_null_or_alternative": True, "inconsistency_score": 2},
                        ],
                        "evidence_matrix": [
                            {"evidence_ref": ev_ids[0], "weight": "medium", "scores": {"H1": "C", "H2": "I"}, "ai_reasoning": "r1"},
                            {"evidence_ref": ev_ids[1], "weight": "low", "scores": {"H1": "N", "H2": "C"}, "ai_reasoning": "r2"},
                        ],
                    }
                )
            p_multi = d / "multi.json"
            cti_assess.save_json(p_multi, rec)

            # Ambiguous --override without --artifact-id fails
            with self.assertRaises(ValueError):
                cti_assess.recalc_ach_record(
                    p_multi,
                    override_specs=[f"{ev_ids[0]}:H1=I"],
                    reviewer="analyst:alice",
                    reason="testing ambiguity",
                )
            # Default reviewer/reason rejected with --override
            with self.assertRaises(ValueError):
                cti_assess.recalc_ach_record(
                    p_multi,
                    artifact_id="ACH-1",
                    override_specs=[f"{ev_ids[0]}:H1=I"],
                )
            # Targeted --artifact-id succeeds
            res_t = cti_assess.recalc_ach_record(
                p_multi,
                artifact_id="ACH-1",
                override_specs=[f"{ev_ids[0]}:H1=I"],
                reviewer="analyst:alice",
                reason="testing targeted override",
            )
            self.assertEqual(res_t["artifact_id"], "ACH-1")

            # Recalc all ACH artifacts without --override
            res_all = cti_assess.recalc_ach_record(p_multi, dry_run=True)
            self.assertEqual(len(res_all["artifacts"]), 2)

            # Multi-ACH blind render merges pivotal_refs without crashing
            md = cti_assess.render_markdown(cti_assess.load_record(p_multi), p_multi, light_blind=True)
            self.assertIn("Lead 1", md)
            self.assertIn("Lead 2", md)

            # review amend updates claim.statement, claim.narrative, cell_overrides, blind_mode
            shutil.copytree(EXAMPLES_DIR, d / "ex")
            p_ex = d / "ex" / "unc6201-grimbolt-attribution.json"
            _, errs_e, _ = cti_assess.review_record(
                p_ex,
                decision="endorse",
                reviewer="analyst:bob",
                rationale="Should reject blind_mode none? No, reject cell_override on endorse.",
                verified_evidence_refs=["E1", "E2"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated direct UNC5221 evolution thoroughly.",
                unanchored=True,
                cell_override_specs=["E1:H1=I"],
                dry_run=True,
            )
            self.assertTrue(errs_e)

            summary, errs_a, _ = cti_assess.review_record(
                p_ex,
                decision="amend",
                reviewer="analyst:bob",
                rationale="Amended statement, narrative, and ACH cell during blind review.",
                verified_evidence_refs=["E1", "E2"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated direct UNC5221 evolution thoroughly.",
                unanchored=True,
                blind_mode="strict",
                claim_statement="UNC6201 likely shares tooling infrastructure with broader PRC-nexus operators.",
                claim_narrative="Updated narrative anchored to [E1] and [E2] after independent check.",
                cell_override_specs=["E6:H1=I"],
                dry_run=True,
            )
            self.assertEqual(errs_a, [], errs_a)
            self.assertEqual(summary["status"], "amended")

            # interactive_review mocked flow
            answers = iter([
                "H2, realistic-possibility, moderate",
                "E1,E2",
                "Evaluated direct UNC5221 tooling evolution as alternative.",
                "endorse",
                "Confirmed after reading full brief and ACH matrix.",
                "A1",
            ])
            with unittest.mock.patch("builtins.input", lambda _prompt="": next(answers)):
                out_buf = io.StringIO()
                with contextlib.redirect_stdout(out_buf):
                    isum, ierrs, _ = cti_assess.interactive_review(
                        p_ex,
                        reviewer="analyst:bob",
                        dry_run=True,
                    )
            self.assertEqual(ierrs, [], ierrs)
            self.assertEqual(isum["status"], "endorsed")

    def test_wave2_cli_all_14_subcommands_and_error_branches(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copytree(EXAMPLES_DIR, d / "ex")
            p_ex = d / "ex" / "unc6201-grimbolt-attribution.json"
            idx_out = d / "ex" / "index.jsonl"

            # query + eval + render --output + index --active-only
            for argv in (
                ["validate", str(d / "ex")],
                ["index", "--dir", str(d / "ex"), "--active-only", "--output", str(idx_out)],
                ["query", "--dir", str(d / "ex"), "--fragile-only", "--active-only", "--limit", "5"],
                ["eval", str(d / "ex")],
                ["render", str(p_ex), "--blind", "--output", str(d / "brief.md")],
                ["calibration", "--dir", str(d / "ex")],
                ["blast-radius", "--dir", str(d / "ex"), "--target", "ASM-2026-002"],
                ["start-review", str(p_ex), "--dry-run"],
                ["resolve", str(p_ex), "--outcome", "confirmed", "--note", "Verified in dry run.", "--force", "--dry-run"],
                ["supersede", str(p_ex), "--out", str(d / "ex" / "v2.json"), "--reviewer", "analyst:a", "--rationale", "Dry run", "--dry-run"],
                ["export-stix", str(p_ex)],
            ):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cti_assess.main(argv), 0, f"Subcommand failed: {argv}")
            self.assertTrue((d / "brief.md").exists())
            # resolve without --force on ai-candidate fails cleanly
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cti_assess.main(["resolve", str(p_ex), "--outcome", "confirmed", "--note", "Should reject.", "--dry-run"]),
                    1,
                )

            # snapshot --relative-to rejects outputs outside base dir
            src = d / "raw.txt"
            src.write_text("raw", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rc_esc = cti_assess.main(
                    ["snapshot", str(src), "--out", str(d / "outside.txt"), "--relative-to", str(d / "ex")]
                )
            self.assertEqual(rc_esc, 1)

            # Real main() exception handler & --debug re-raise
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cti_assess.main(["validate", str(d / "missing.json")]), 1)
            with self.assertRaises(FileNotFoundError):
                cti_assess.main(["--debug", "validate", str(d / "missing.json")])

            # Subprocess smoke test
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "cti_assess.py"), "eval", str(EXAMPLES_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            eval_data = json.loads(proc.stdout)
            self.assertEqual(eval_data["count"], 8)
            self.assertEqual(eval_data["valid_count"], 8)

            # load_record error branches
            bad_json = d / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                cti_assess.load_record(bad_json)
            bad_list = d / "list.json"
            bad_list.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.load_record(bad_list)
            bad_ext = d / "file.txt"
            bad_ext.write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.load_record(bad_ext)
            bad_md = d / "unclosed.md"
            bad_md.write_text("---\nschema_version: '0.1.0'\nno closing fence", encoding="utf-8")
            with self.assertRaises(ValueError):
                cti_assess.load_record(bad_md)

            # Skills sanity lint: no search_web, no home paths, no project <id> --level l2 without --dir
            skills_root = BASE_DIR / ".agents" / "skills"
            for sk in sorted(skills_root.glob("*/SKILL.md")):
                txt = sk.read_text(encoding="utf-8")
                self.assertNotIn("search_web", txt, f"search_web found in {sk}")
                self.assertNotIn("file:///C:/Users/", txt, f"home path found in {sk}")
                self.assertNotIn("file:///Users/", txt, f"home path found in {sk}")
                self.assertNotIn("file:///home/", txt, f"home path found in {sk}")
                self.assertNotIn("project <id> --level l2\n", txt, f"missing --dir in {sk}")

    def test_wave3_multi_reviewer_quorum_and_post_flag_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copytree(EXAMPLES_DIR / "snapshots", d / "snapshots")
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "virtualization-hunt-prioritization.json"))
            rec.get("provenance", {}).pop("formal_workpaper_ref", None)
            rec["modules_enabled"].append("team-governance")
            rec["team_governance"] = {
                "owner": "analyst:r1",
                "required_reviewers": 2,
                "dissemination_clearance": "team-internal",
            }
            p = d / "two_person.json"
            cti_assess.save_json(p, rec)

            # Claim review with --reviewer
            s_claim, e_claim, _ = cti_assess.start_review_record(p, reviewer="analyst:r1")
            self.assertEqual(e_claim, [], e_claim)
            self.assertEqual(s_claim["status"], "in-review")
            self.assertEqual(s_claim["claimed_by"], "analyst:r1")
            self.assertEqual(cti_assess.load_record(p)["reviews"][-1]["decision"], "claim-review")

            # Optimistic lock rejects stale timestamp
            with self.assertRaises(ValueError):
                cti_assess.review_record(
                    p,
                    decision="endorse",
                    reviewer="analyst:r1",
                    rationale="Stale lock test.",
                    verified_evidence_refs=["E1"],
                    reviewed_assumption_ids=["A1"],
                    alternative_considered="Evaluated narrow rule focus thoroughly.",
                    unanchored=True,
                    if_updated_at="1999-01-01T00:00:00Z",
                )

            # Reviewer #1 saves cleanly while keeping status=in-review (approvals: 1/2)
            s1, e1, _ = cti_assess.review_record(
                p,
                decision="endorse",
                reviewer="analyst:r1",
                rationale="First approval.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated narrow signature-only alternative.",
                unanchored=True,
            )
            self.assertEqual(e1, [], e1)
            self.assertEqual(s1["status"], "in-review")
            self.assertEqual(s1["approvals"], "1/2")
            self.assertFalse(s1["quorum_met"])
            self.assertEqual(cti_assess.load_record(p)["judgment"]["effective_judgment"]["set_by"], "ai-unreviewed")

            # Reviewer #2 completes quorum -> status=endorsed, set_by=human-endorsed
            _, e2, _ = cti_assess.review_record(
                p,
                decision="endorse",
                reviewer="lead:r2",
                rationale="Second approval completes quorum.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated narrow signature-only alternative.",
                unanchored=True,
                clearance="external-tlp-amber-strict",
            )
            # external-tlp-amber-strict rejects internal:// evidence URI in ASM-2026-003
            self.assertTrue(any("non-external" in e for e in e2), e2)

            # Retry without external clearance succeeds and meets quorum
            s2_ok, e2_ok, _ = cti_assess.review_record(
                p,
                decision="endorse",
                reviewer="lead:r2",
                rationale="Second approval completes quorum (team-internal).",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated narrow signature-only alternative.",
                unanchored=True,
            )
            self.assertEqual(e2_ok, [], e2_ok)
            self.assertEqual(s2_ok["status"], "endorsed")
            self.assertEqual(s2_ok["approvals"], "2/2")
            self.assertTrue(s2_ok["quorum_met"])

            # flag-needs-review resets quorum so a single post-flag reviewer stays in-review (1/2)
            flagged_rec = cti_assess.load_record(p)
            flagged_rec["status"] = "needs-review"
            prev_h = flagged_rec["reviews"][-1]["audit_hash"]
            flag_ev = {
                "review_id": f"REV-{len(flagged_rec['reviews']) + 1:03d}",
                "reviewer": "system:blast-radius",
                "reviewed_at": cti_assess.utc_now_iso(),
                "decision": "flag-needs-review",
                "rationale": "Upstream assumption changed.",
            }
            flag_ev["audit_hash"] = cti_assess.compute_review_audit_hash(flagged_rec, flag_ev, prev_h)
            flagged_rec["reviews"].append(flag_ev)
            cti_assess.save_json(p, flagged_rec)
            s3, e3, _ = cti_assess.review_record(
                p,
                decision="endorse",
                reviewer="analyst:r1",
                rationale="Post-flag re-approval 1 of 2.",
                verified_evidence_refs=["E1"],
                reviewed_assumption_ids=["A1"],
                alternative_considered="Evaluated narrow signature-only alternative.",
                unanchored=True,
            )
            self.assertEqual(e3, [], e3)
            self.assertEqual(s3["status"], "in-review")
            self.assertEqual(s3["approvals"], "1/2")
            self.assertFalse(s3["quorum_met"])

    def test_wave3_consumer_render_banners_signposts_and_worksheet(self) -> None:
        p_gov = FIXTURES_DIR / "team-governed-resolved.json"
        rec_gov = cti_assess.load_record(p_gov)
        full_md = cti_assess.render_markdown(rec_gov, p_gov)
        cons_md = cti_assess.render_markdown(rec_gov, p_gov, consumer=True)

        # Header dates, owner, title, plain-English PHIA, outcome, interop, signpost table
        self.assertIn("Edge Gateway Exploitation Exposure (TLP:GREEN)", full_md)
        self.assertIn("Likely (≈55% to ≈75%)", full_md)
        self.assertIn("**Created:**", full_md)
        self.assertIn("**Owner:** `analyst:a.rivera`", full_md)
        self.assertIn("Outcome / Resolution:", full_md)
        self.assertIn("`confirmed`", full_md)
        self.assertIn("PIR-01", full_md)
        self.assertIn("## Interoperability (STIX / External Refs)", full_md)
        self.assertIn("| ID | Direction & Target | Observable | Status | Owner | Action / Monitor |", full_md)
        self.assertIn("de:r.kim", full_md)
        # Consumer mode omits audit diff & routing rationale
        self.assertIn("[CONSUMER BRIEF]", cons_md)
        self.assertNotIn("AI vs. Effective Human Judgment Diff", cons_md)
        self.assertNotIn("routing=", cons_md)
        # Decision Context appears before AI vs Human diff in full render
        self.assertLess(
            full_md.index("## Decision Context (So What?)"),
            full_md.index("## AI vs. Effective Human Judgment Diff"),
        )

        # Status banners & expanded ACH target labels
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_ach = cti_assess.load_record(p_ach)
        ach_full = cti_assess.render_markdown(rec_ach, p_ach)
        ach_blind = cti_assess.render_markdown(rec_ach, p_ach, blind=True)
        self.assertIn("UNREVIEWED AI DRAFT", ach_full)
        self.assertIn("Distinct PRC-Nexus Cluster Sharing Quartermaster/Tooling Pipeline", ach_full)
        self.assertIn("Assumptions to verify after reveal", ach_blind)

        gap_rec = cti_assess.load_record(EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json")
        self.assertIn("HALTED - COLLECTION GAP", cti_assess.render_markdown(gap_rec, EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"))
        ret_rec = copy.deepcopy(rec_gov)
        ret_rec["status"] = "retracted"
        self.assertIn("RETRACTED - DO NOT USE", cti_assess.render_markdown(ret_rec, p_gov))

    def test_wave3_query_stale_filters_calibration_and_stix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copytree(FIXTURES_DIR, d / "fx")
            fx = d / "fx"

            # Build index then make stale by touching a fixture JSON
            idx_path = fx / "index.jsonl"
            with contextlib.redirect_stdout(io.StringIO()):
                cti_assess.main(["index", "--dir", str(fx), "--output", str(idx_path)])
            p_gov = fx / "team-governed-resolved.json"
            idx_path.write_text(idx_path.read_text(encoding="utf-8"), encoding="utf-8")
            import os as _os
            import time as _time
            _os.utime(p_gov, (_time.time() + 10, _time.time() + 10))
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                res = cti_assess.query_index(
                    fx,
                    statuses=["endorsed", "amended"],
                    clearance="external-tlp-green",
                    consumer="executive-risk",
                    owner="analyst:a.rivera",
                    tier=2,
                    sort_by="assessment_id",
                )
            self.assertTrue(res["index_stale"])
            self.assertIn("stale", err_buf.getvalue().lower())
            self.assertEqual([i["assessment_id"] for i in res["items"]], ["ASM-2026-099"])

            # Table format CLI + --refresh clears staleness
            tbl_buf = io.StringIO()
            with contextlib.redirect_stdout(tbl_buf):
                rc_tbl = cti_assess.main(["query", "--dir", str(fx), "--refresh", "--format", "table", "--sort", "tier"])
            self.assertEqual(rc_tbl, 0)
            self.assertIn("ASM-2026-099", tbl_buf.getvalue())

            # Calibration: paired AI vs human Brier, by_reviewer, by_claim_type, retracted handling
            cal = cti_assess.compute_calibration(fx)
            self.assertEqual(cal["resolved_count"], 1)
            self.assertEqual(cal["paired_ai_vs_human"]["n"], 1)
            self.assertEqual(cal["paired_ai_vs_human"]["brier_delta"], 0.0)
            self.assertIn("analyst:a.rivera", cal["process_audit"]["by_reviewer"])
            self.assertIn("lead:m.chen", cal["process_audit"]["by_reviewer"])
            self.assertIn("exposure", cal["process_audit"]["by_claim_type"])
            self.assertIn("retracted", cal["process_audit"]["decisions"])

            # Blast-radius bare STIX ID matches interop.stix_refs[] and stix:// links
            br = cti_assess.compute_blast_radius(fx, "malware--3a1b8f00-1122-4333-8444-5566778899aa")
            self.assertGreaterEqual(br["impacted_count"], 1)
            self.assertTrue(any("interop:stix_ref" in v for vals in br["direct"].values() for v in vals))

            # export-stix produces valid STIX 2.1 bundle with identity, extension-definition, marking-definition, report, opinions, relationship
            bundle = cti_assess.export_stix_bundle(p_gov)
            self.assertEqual(bundle["type"], "bundle")
            obj_types = {o["type"] for o in bundle["objects"]}
            self.assertEqual(
                obj_types,
                {"identity", "extension-definition", "marking-definition", "report", "opinion", "relationship"},
            )
            report = next(o for o in bundle["objects"] if o["type"] == "report")
            self.assertEqual(report["confidence"], 65)

    def test_wave3_supersede_cleanup_eval_orphans_and_templates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copytree(FIXTURES_DIR, d / "fx")
            p_gov = d / "fx" / "team-governed-resolved.json"
            v2_path = d / "fx" / "team-governed-v2.json"

            # supersede clears calibration, resets verified_by_human, downgrades external-tlp-*
            sup, sup_errs, _ = cti_assess.supersede_record(
                p_gov,
                out_path=v2_path,
                reviewer="lead:m.chen",
                rationale="New firmware advisory released.",
            )
            self.assertEqual(sup_errs, [], sup_errs)
            self.assertIn("downstream_dependents", sup)
            v2 = cti_assess.load_record(v2_path)
            self.assertIsNone(v2["judgment"]["calibration"]["outcome"])
            self.assertFalse(v2["evidence"][0]["verified_by_human"])
            self.assertEqual(v2["team_governance"]["dissemination_clearance"], "internal-draft")
            self.assertEqual(v2["judgment"]["effective_judgment"]["set_by"], "ai-unreviewed")

            # eval returns orphan path lists and status_counts
            orphan = d / "fx" / "snapshots" / "orphan.txt"
            orphan.write_text("unused", encoding="utf-8")
            ev_res = cti_assess.evaluate_assessments(d / "fx")
            self.assertIn("snapshots/orphan.txt", ev_res["orphaned_snapshots"])
            self.assertIn("status_counts", ev_res)
            self.assertIn("blind_audit_noncompliant_count", ev_res)
            self.assertIn("unactionable_tier23_warnings", ev_res)

            # Missing schema file warning is distinct from missing jsonschema warning
            rec = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
            _, w_missing_schema = cti_assess.validate_record(rec, FIXTURES_DIR / "worked-example-assessment.json", schema_path=d / "no-such-schema.json")
            if cti_assess.jsonschema is not None:
                self.assertTrue(any("schema file not found" in w for w in w_missing_schema), w_missing_schema)

            # External TLP hygiene rejects internal URIs in signposts, pivots, input_refs
            bad_tlp = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            bad_tlp["sat_artifacts"][2]["signposts"][0]["query_or_monitor_ref"] = "siem://hunt/internal"
            bad_tlp["collection_gaps"] = [{"id": "G1", "gap": "Gap", "priority": "high", "recommended_pivot": "opencti://entity/1"}]
            bad_tlp["provenance"]["input_refs"].append("internal://raw/dossier")
            errs_tlp, _ = cti_assess.validate_record(bad_tlp, p_gov)
            self.assertTrue(any("signpost URI" in e for e in errs_tlp), errs_tlp)
            self.assertTrue(any("collection_gap pivot URI" in e for e in errs_tlp), errs_tlp)
            self.assertTrue(any("input_refs URI" in e for e in errs_tlp), errs_tlp)

            # Tier 3 missing decision_context warns
            no_dc = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json"))
            no_dc.pop("decision_context", None)
            _, w_nodc = cti_assess.validate_record(no_dc, FIXTURES_DIR / "tier3-contested-attribution.json")
            self.assertTrue(any("omits decision_context" in w for w in w_nodc), w_nodc)

        # Canonical JSON starter templates validate with 0 errors and 0 warnings
        for tname in ("tier1-triage-signal.json", "tier2-assessment.json", "tier3-high-stakes-ach.json"):
            tp = TEMPLATES_DIR / tname
            errs_t, warns_t = cti_assess.validate_record(cti_assess.load_record(tp), tp)
            self.assertEqual(errs_t, [], errs_t)
            self.assertNoDomainWarnings(warns_t, warns_t)

        # tier3-high-stakes-ach.json ACH shows H1 leading H3 as a close call (no 0-0 tie)
        t3_json = cti_assess.load_record(TEMPLATES_DIR / "tier3-high-stakes-ach.json")
        t3_ach = next(s for s in t3_json["sat_artifacts"] if s["technique"] == "ach")
        self.assertEqual(t3_ach["leading_hypothesis_id"], "H1")
        self.assertEqual(t3_ach["sensitivity"]["score_margin"], 2)
        self.assertTrue(t3_ach["sensitivity"]["close_call"])
        self.assertNotIn("tied_leading_hypothesis_ids", t3_ach["sensitivity"])

    def test_schema_review_tightenings_and_stdlib_parity(self) -> None:
        """Verify Draft 2020-12 schema tightenings both standalone and via validate_record/stdlib fallback."""
        schema_path = BASE_DIR / "schema" / "assessment.schema.json"
        schema = cti_assess.load_json(schema_path)
        base_endorsed = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        base_candidate = cti_assess.load_record(EXAMPLES_DIR / "unc6201-grimbolt-attribution.json")
        base_gap = cti_assess.load_record(FIXTURES_DIR / "collection-gap-clustering.json")
        dummy_path = FIXTURES_DIR / "worked-example-assessment.json"

        def _schema_errors(rec: dict[str, Any]) -> list[str]:
            if cti_assess.jsonschema is None:
                return []
            v = cti_assess.jsonschema.Draft202012Validator(
                schema, format_checker=cti_assess.jsonschema.Draft202012Validator.FORMAT_CHECKER
            )
            return [e.message for e in v.iter_errors(rec)]

        def _stdlib_errors(rec: dict[str, Any]) -> list[str]:
            return cti_assess._stdlib_schema_check(rec, dummy_path)

        # 1. Split endorsed/amended set_by pairings & non-null judgment rules
        bad_end = copy.deepcopy(base_endorsed)
        bad_end["status"] = "endorsed"
        bad_end["judgment"]["effective_judgment"]["set_by"] = "human-overridden"
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_end))
        self.assertTrue(_stdlib_errors(bad_end))

        bad_amd = copy.deepcopy(base_endorsed)
        bad_amd["status"] = "amended"
        bad_amd["judgment"]["effective_judgment"]["set_by"] = "human-endorsed"
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_amd))
        self.assertTrue(_stdlib_errors(bad_amd))

        bad_end_null = copy.deepcopy(base_endorsed)
        bad_end_null["status"] = "endorsed"
        bad_end_null["judgment"]["effective_judgment"]["set_by"] = "human-endorsed"
        bad_end_null["judgment"]["effective_judgment"]["estimative_probability"] = None
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_end_null))
        self.assertTrue(_stdlib_errors(bad_end_null))

        # 2. ai-candidate rejects ai_judgment=null or null probability/confidence
        bad_cand_null_obj = copy.deepcopy(base_candidate)
        bad_cand_null_obj["judgment"]["ai_judgment"] = None
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_cand_null_obj))
        self.assertTrue(_stdlib_errors(bad_cand_null_obj))

        bad_cand_null_prob = copy.deepcopy(base_candidate)
        bad_cand_null_prob["judgment"]["ai_judgment"]["analytic_confidence"] = None
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_cand_null_prob))
        self.assertTrue(_stdlib_errors(bad_cand_null_prob))

        # 3. human-authored requires ai_judgment=null and non-null effective_judgment
        good_human = copy.deepcopy(base_candidate)
        good_human["status"] = "human-authored"
        good_human["provenance"]["author_type"] = "human"
        good_human["judgment"]["ai_judgment"] = None
        good_human["judgment"]["effective_judgment"]["set_by"] = "human-authored"
        if cti_assess.jsonschema is not None:
            self.assertEqual(_schema_errors(good_human), [])
        self.assertEqual(_stdlib_errors(good_human), [])

        bad_human = copy.deepcopy(good_human)
        bad_human["judgment"]["ai_judgment"] = {
            "estimative_probability": "likely",
            "analytic_confidence": "low",
        }
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_human))
        self.assertTrue(_stdlib_errors(bad_human))

        # collection-gap still permits null probability/confidence
        if cti_assess.jsonschema is not None:
            self.assertEqual(_schema_errors(base_gap), [])
        self.assertEqual(_stdlib_errors(base_gap), [])

        # 4. rejected, deferred, needs-review, superseded require reviews[]; in-review allows []
        for st in ("rejected", "deferred", "needs-review", "superseded"):
            bad_st = copy.deepcopy(base_candidate)
            bad_st["status"] = st
            bad_st["reviews"] = []
            if cti_assess.jsonschema is not None:
                self.assertTrue(_schema_errors(bad_st), f"Expected schema error for status={st}")
            self.assertTrue(_stdlib_errors(bad_st), f"Expected stdlib error for status={st}")

        ok_in_review = copy.deepcopy(base_candidate)
        ok_in_review["status"] = "in-review"
        ok_in_review["reviews"] = []
        if cti_assess.jsonschema is not None:
            self.assertEqual(_schema_errors(ok_in_review), [])
        self.assertEqual(_stdlib_errors(ok_in_review), [])

        # 5. Standalone schema module gating & external-tlp-* status gating
        if cti_assess.jsonschema is not None:
            bad_tg = copy.deepcopy(base_candidate)
            bad_tg["modules_enabled"] = [m for m in bad_tg["modules_enabled"] if m != "team-governance"]
            bad_tg["team_governance"] = {"owner": "team:cti"}
            self.assertTrue(_schema_errors(bad_tg))

            bad_interop = copy.deepcopy(base_candidate)
            bad_interop["modules_enabled"] = [m for m in bad_interop["modules_enabled"] if m != "interop-stix-prov"]
            bad_interop["interop"] = {"prov_bundle_uri": "https://example.org/prov"}
            self.assertTrue(_schema_errors(bad_interop))

            bad_tlp = copy.deepcopy(base_candidate)
            if "team-governance" not in bad_tlp["modules_enabled"]:
                bad_tlp["modules_enabled"].append("team-governance")
            bad_tlp["team_governance"] = {"dissemination_clearance": "external-tlp-green"}
            self.assertTrue(_schema_errors(bad_tlp))

            # 6. Standalone schema links[].target_id format checks
            for ttype, bad_tid in (
                ("assumption", "ASM-2026-001"),
                ("external_uri", "example.org/report"),
                ("stix_object", "not-a-stix-id"),
            ):
                bad_lk = copy.deepcopy(base_candidate)
                bad_lk["links"] = [{"relationship": "depends_on", "target_type": ttype, "target_id": bad_tid}]
                self.assertTrue(_schema_errors(bad_lk), f"Expected error for {ttype}={bad_tid}")

            # 7. achArtifact rejects workpaper_ref=null (no matrix) and evidence_matrix=[]
            bad_ach_null = copy.deepcopy(base_candidate)
            ach_obj = next(a for a in bad_ach_null["sat_artifacts"] if a["technique"] == "ach")
            ach_obj.pop("evidence_matrix", None)
            ach_obj["workpaper_ref"] = None
            self.assertTrue(_schema_errors(bad_ach_null))

            bad_ach_empty = copy.deepcopy(base_candidate)
            ach_obj2 = next(a for a in bad_ach_empty["sat_artifacts"] if a["technique"] == "ach")
            ach_obj2["evidence_matrix"] = []
            ach_obj2.pop("workpaper_ref", None)
            self.assertTrue(_schema_errors(bad_ach_empty))

            # 8. indicators-signposts accepts optional workpaper_ref
            ok_sp = copy.deepcopy(base_candidate)
            sp_obj = next(a for a in ok_sp["sat_artifacts"] if a["technique"] == "indicators-signposts")
            sp_obj["workpaper_ref"] = "workpapers/signposts-queries.md"
            self.assertEqual(_schema_errors(ok_sp), [])

            # 9. relativeRef rejects backslashes, URI schemes, and leading/trailing whitespace
        for bad_ref in ("snapshots\\E1.md", "https://example.org/snap.md", " snapshots/E1.md", "   "):
            bad_rr = copy.deepcopy(base_candidate)
            bad_rr["evidence"][0]["snapshot_ref"] = bad_ref
            bad_rr["evidence"][0]["content_hash"] = "sha256:" + ("a" * 64)
            if cti_assess.jsonschema is not None:
                self.assertTrue(_schema_errors(bad_rr), f"Expected relativeRef error for {bad_ref!r}")
            with self.assertRaises(ValueError):
                cti_assess.resolve_workpaper_path(dummy_path, bad_ref)

        # 10. Removed deprecated reviews[].supersedes_assessment_id rejected
        bad_dep = copy.deepcopy(base_endorsed)
        bad_dep["reviews"][0]["supersedes_assessment_id"] = "ASM-2025-001"
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_dep))
        self.assertTrue(_stdlib_errors(bad_dep))

        # 11. Partial admiralty_grade and empty optional wrappers rejected
        bad_adm = copy.deepcopy(base_candidate)
        bad_adm["evidence"][0]["source_grading"]["admiralty_grade"] = {"reliability": "B"}
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(bad_adm))
        self.assertTrue(_stdlib_errors(bad_adm))

        for field_name, mod_name in (
            ("team_governance", "team-governance"),
            ("interop", "interop-stix-prov"),
        ):
            empty_mod = copy.deepcopy(base_candidate)
            if mod_name not in empty_mod["modules_enabled"]:
                empty_mod["modules_enabled"].append(mod_name)
            empty_mod[field_name] = {}
            if cti_assess.jsonschema is not None:
                self.assertTrue(_schema_errors(empty_mod), f"Expected error for empty {field_name}")
            self.assertTrue(_stdlib_errors(empty_mod), f"Expected stdlib error for empty {field_name}")

        empty_sg = copy.deepcopy(base_candidate)
        empty_sg["evidence"][0]["source_grading"] = {}
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(empty_sg))
        self.assertTrue(_stdlib_errors(empty_sg))

        empty_sig = copy.deepcopy(base_candidate)
        empty_sig["judgment"]["ai_signal"] = {}
        if cti_assess.jsonschema is not None:
            self.assertTrue(_schema_errors(empty_sig))
        self.assertTrue(_stdlib_errors(empty_sig))

        # 12. chronology accepts 1-, 3-, and 9-digit fractional seconds on Python 3.10
        chr_rec = copy.deepcopy(base_endorsed)
        chr_rec["sat_artifacts"].append(
            {
                "technique": "chronology",
                "artifact_id": "CHR-FRAC",
                "events": [
                    {
                        "id": "T1",
                        "event_time": "2026-01-10T12:00:00.1Z",
                        "event": "First event with 1-digit fractional second.",
                        "evidence_refs": ["E1"],
                    },
                    {
                        "id": "T2",
                        "event_time": "2026-01-10T12:00:00.123Z",
                        "reported_at": "2026-01-10T12:05:00.123456789Z",
                        "event": "Second event with 3- and 9-digit fractional seconds.",
                        "evidence_refs": ["E1"],
                    },
                ],
            }
        )
        errs_chr, _ = cti_assess.validate_record(chr_rec, dummy_path)
        self.assertEqual(errs_chr, [], errs_chr)

    def test_decision_context_interim_posture_validation_and_render(self) -> None:
        p = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["decision_context"]["interim_posture"] = "Allow-list OAuth Connected Apps while gaps remain open."
        errs, warns = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)
        self.assertNoDomainWarnings(warns, warns)
        self.assertIn("Interim Defensive Posture:", cti_assess.render_markdown(rec, p, blind=False))
        self.assertIn("Interim Defensive Posture:", cti_assess.render_markdown(rec, p, blind=True))

        rec_bad = copy.deepcopy(rec)
        rec_bad["decision_context"]["interim_posture"] = "x" * 241
        errs_bad, _ = cti_assess.validate_record(rec_bad, p)
        self.assertTrue(any("interim_posture" in e for e in errs_bad), errs_bad)

    def test_ach_low_weight_only_and_single_group_dominant_warnings(self) -> None:
        p = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        base = cti_assess.load_record(p)
        # Baseline ASM-2026-002 has low confidence + devils-advocacy -> 0 domain warnings
        _, warns_base = cti_assess.validate_record(base, p)
        self.assertNoDomainWarnings(warns_base, warns_base)

        # Low-weight-only close_call without devils-advocacy or with moderate confidence -> warning
        with tempfile.TemporaryDirectory() as td:
            shutil.copytree(EXAMPLES_DIR / "snapshots", Path(td) / "snapshots")
            wp_dir = Path(td) / "workpapers"
            wp_dir.mkdir()
            rec_path = Path(td) / "lw-pivotal.json"
            wp_src = EXAMPLES_DIR / "workpapers" / "ASM-2026-002.ach.json"
            wp_data = cti_assess.load_json(wp_src)
            for row in wp_data["evidence_matrix"]:
                if row["evidence_ref"] in {"E6", "E8"}:
                    row["scores"]["H1"] = "I"
            wp_dst = wp_dir / "lw-pivotal.ach.json"
            cti_assess.save_json(wp_dst, wp_data)

            lw = copy.deepcopy(base)
            lw.get("provenance", {}).pop("formal_workpaper_ref", None)
            ach_lw = next(a for a in lw["sat_artifacts"] if a["technique"] == "ach")
            ach_lw["workpaper_ref"] = "workpapers/lw-pivotal.ach.json"
            cti_assess.save_json(rec_path, lw)
            cti_assess.recalc_ach_record(rec_path)

            no_da = cti_assess.load_record(rec_path)
            no_da["sat_artifacts"] = [a for a in no_da["sat_artifacts"] if a.get("technique") != "devils-advocacy"]
            _, warns_no_da = cti_assess.validate_record(no_da, rec_path)
            self.assertTrue(
                any("low-weight pivotal row" in w for w in warns_no_da),
                warns_no_da,
            )

            mod_conf = cti_assess.load_record(rec_path)
            mod_conf["judgment"]["ai_judgment"]["analytic_confidence"] = "moderate"
            mod_conf["judgment"]["effective_judgment"]["analytic_confidence"] = "moderate"
            _, warns_mod = cti_assess.validate_record(mod_conf, rec_path)
            self.assertTrue(
                any("low-weight pivotal row" in w for w in warns_mod),
                warns_mod,
            )

        # single_group_dominant=True with moderate confidence -> warning
        with tempfile.TemporaryDirectory() as td:
            shutil.copytree(EXAMPLES_DIR / "snapshots", Path(td) / "snapshots")
            wp_dir = Path(td) / "workpapers"
            wp_dir.mkdir()
            rec_path = Path(td) / "single-grp.json"
            sg = copy.deepcopy(base)
            sg.get("provenance", {}).pop("formal_workpaper_ref", None)
            sg["judgment"]["ai_judgment"]["analytic_confidence"] = "moderate"
            sg["judgment"]["effective_judgment"]["analytic_confidence"] = "moderate"
            wp_src = EXAMPLES_DIR / "workpapers" / "ASM-2026-002.ach.json"
            wp_data = cti_assess.load_json(wp_src)
            for row in wp_data["evidence_matrix"]:
                row["independence_group"] = "one-group"
            wp_dst = wp_dir / "single-grp.ach.json"
            cti_assess.save_json(wp_dst, wp_data)
            ach = next(a for a in sg["sat_artifacts"] if a["technique"] == "ach")
            ach["workpaper_ref"] = "workpapers/single-grp.ach.json"
            cti_assess.save_json(rec_path, sg)
            cti_assess.recalc_ach_record(rec_path)
            reloaded = cti_assess.load_record(rec_path)
            _, warns_sg = cti_assess.validate_record(reloaded, rec_path)
            self.assertTrue(
                any("single_group_dominant=True" in w for w in warns_sg),
                warns_sg,
            )

    def test_render_single_source_concentration_callout(self) -> None:
        p = EXAMPLES_DIR / "artex-agentic-foresight.json"
        rec = cti_assess.load_record(p)
        full_md = cti_assess.render_markdown(rec, p, blind=False)
        blind_md = cti_assess.render_markdown(rec, p, blind=True)
        self.assertIn("single-source concentration: review corroboration gaps", full_md)
        self.assertIn("single-source concentration: review corroboration gaps", blind_md)

    def test_baseline_context_excluded_from_unique_source_count(self) -> None:
        rec = {
            "evidence": [
                {"id": "E1", "source_ref": "https://vendor.example/post-1", "source_group": "V1", "observation_kind": "osint-report"},
                {"id": "E2", "source_ref": "https://vendor.example/post-2", "source_group": "V1", "observation_kind": "osint-report"},
                {"id": "E3", "source_ref": "https://gov.example/context", "observation_kind": "baseline-context"},
            ]
        }
        self.assertEqual(cti_assess.compute_unique_source_count(rec), 1)
        rec["evidence"].append(
            {"id": "E4", "source_ref": "internal://telemetry/edr-check", "observation_kind": "telemetry"}
        )
        self.assertEqual(cti_assess.compute_unique_source_count(rec), 2)

    def test_ach_sensitivity_exact_tie_pivotal_semantics(self) -> None:
        hyps = [
            {"id": "H1", "label": "A", "is_null_or_alternative": False, "inconsistency_score": 0},
            {"id": "H2", "label": "B", "is_null_or_alternative": False, "inconsistency_score": 0},
            {"id": "H3", "label": "Null", "is_null_or_alternative": True, "inconsistency_score": 0},
        ]
        # Clean 0-0 tie with zero penalties on H1/H2: removing any single row keeps {H1, H2} tied
        rows_clean = [
            {"evidence_ref": "E1", "weight": "high", "independence_group": "g1", "scores": {"H1": "CC", "H2": "C", "H3": "I"}, "ai_reasoning": "r1"},
            {"evidence_ref": "E2", "weight": "low", "independence_group": "g2", "scores": {"H1": "N", "H2": "CC", "H3": "I"}, "ai_reasoning": "r2"},
        ]
        sens_clean = cti_assess.compute_ach_sensitivity(hyps, rows_clean)
        self.assertEqual(sens_clean["score_margin"], 0)
        self.assertTrue(sens_clean["close_call"])
        self.assertEqual(sens_clean["tied_leading_hypothesis_ids"], ["H1", "H2"])
        self.assertEqual(sens_clean["pivotal_evidence_refs"], [])
        self.assertNotIn("pivotal_independence_groups", sens_clean)

        # 1-1 tie where removing E1 breaks the tie to H2 and removing E2 breaks it to H1
        rows_cancel = [
            {"evidence_ref": "E1", "weight": "low", "independence_group": "g1", "scores": {"H1": "I", "H2": "C", "H3": "II"}, "ai_reasoning": "r1"},
            {"evidence_ref": "E2", "weight": "low", "independence_group": "g2", "scores": {"H1": "C", "H2": "I", "H3": "II"}, "ai_reasoning": "r2"},
        ]
        sens_cancel = cti_assess.compute_ach_sensitivity(hyps, rows_cancel)
        self.assertEqual(sens_cancel["score_margin"], 0)
        self.assertEqual(sens_cancel["tied_leading_hypothesis_ids"], ["H1", "H2"])
        self.assertEqual(sens_cancel["pivotal_evidence_refs"], ["E1", "E2"])
        self.assertEqual(sens_cancel["pivotal_independence_groups"], ["g1", "g2"])

    def test_captured_at_later_than_record_timestamp_warning(self) -> None:
        p = EXAMPLES_DIR / "artex-agentic-foresight.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["evidence"][0]["captured_at"] = "2026-10-23T08:45:00Z"
        _, warns_ok = cti_assess.validate_record(rec, p)
        self.assertNoDomainWarnings(warns_ok, warns_ok)

        rec["evidence"][0]["captured_at"] = "2026-12-21T09:37:50Z"
        _, warns_late = cti_assess.validate_record(rec, p)
        self.assertTrue(
            any("captured_at" in w and "later than assessment" in w for w in warns_late),
            warns_late,
        )


if __name__ == "__main__":
    unittest.main()
