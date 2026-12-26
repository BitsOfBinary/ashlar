#!/usr/bin/env python3
"""Phase 5 regression tests: strict blind-review isolation, --neutral L1/L2, and L2 security."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
EXAMPLES_DIR = BASE_DIR / "examples"
FIXTURES_DIR = BASE_DIR / "tests" / "fixtures"

sys.path.insert(0, str(SCRIPTS_DIR))
import cti_assess  # noqa: E402


class TestBlindAndNeutral(unittest.TestCase):
    def test_strict_blind_hides_kac_ids_links_and_cluster_gap_enums(self) -> None:
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_ach = cti_assess.load_record(p_ach)
        md_ach = cti_assess.render_markdown(rec_ach, p_ach, blind=True)
        self.assertIn("<KAC_IDS_AFTER_REVEAL>", md_ach)
        self.assertNotIn("Local high-fragility IDs hidden until Stage 2 (`A", md_ach)
        self.assertIn("hidden until Stage 2", md_ach)

        # Links masked in strict blind mode
        rec_lk = copy.deepcopy(rec_ach)
        rec_lk["links"] = [
            {
                "relationship": "contradicts",
                "target_type": "assessment",
                "target_id": "ASM-2026-001",
                "note": "Directly opposes prior claim.",
            }
        ]
        md_lk = cti_assess.render_markdown(rec_lk, p_ach, blind=True)
        self.assertNotIn("contradicts", md_lk)
        self.assertNotIn("Directly opposes prior claim.", md_lk)
        self.assertIn("[linked]", md_lk)

        # Cluster-diamond enum masked inside collection_gaps[].resolves under strict blind
        p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        rec_gap = copy.deepcopy(cti_assess.load_record(p_gap))
        rec_gap["collection_gaps"][0]["resolves"].append("handoff-iab-to-affiliate")
        md_gap = cti_assess.render_markdown(rec_gap, p_gap, blind=True)
        self.assertIn("[masked-hypothesis]", md_gap)
        self.assertNotIn("handoff-iab-to-affiliate", md_gap)

    def test_blind_hides_verified_by_human_and_single_decision_path(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["evidence"][0]["verified_by_human"] = True
        rec["decision_context"]["if_leading_holds"] = "Deploy emergency block rule."
        rec["decision_context"].pop("if_alternative_holds", None)
        md = cti_assess.render_markdown(rec, p, blind=True)
        self.assertNotIn("Unverified items:", md)
        self.assertIn("- **Decision Path:** Deploy emergency block rule.", md)
        self.assertNotIn("- **Decision Path A:**", md)

    def test_consumer_includes_qoi_and_collection_gap_formats_null(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        cons_md = cti_assess.render_markdown(cti_assess.load_record(p), p, consumer=True)
        self.assertIn("SAT: Quality of Information", cons_md)

        p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        gap_md = cti_assess.render_markdown(cti_assess.load_record(p_gap), p_gap)
        self.assertNotIn("`None`", gap_md)
        self.assertIn("- (halted)", gap_md)

    def test_consumer_brief_trims_internal_metadata_and_populates_qoi(self) -> None:
        p_ach = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        cons_ach = cti_assess.render_markdown(cti_assess.load_record(p_ach), p_ach, consumer=True)
        self.assertIn("## Key Sources & Evidence", cons_ach)
        self.assertNotIn("| Kind | Verified | Snapshot |", cons_ach)
        self.assertNotIn("grp:GTIG", cons_ach)
        self.assertNotIn("decep:low", cons_ach)
        self.assertIn("Corroboration Gaps:", cons_ach)
        self.assertIn("→ Direct UNC5221 Tooling Evolution", cons_ach)
        self.assertNotIn("→ `H1`", cons_ach)

        p_clean = EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"
        rec_clean = copy.deepcopy(cti_assess.load_record(p_clean))
        for art in rec_clean.get("sat_artifacts") or []:
            if art.get("technique") == "quality-of-info":
                art["circularity_flags"] = []
                art["corroboration_gaps"] = []
                art["deception_flags"] = []
        cons_clean = cti_assess.render_markdown(rec_clean, p_clean, consumer=True)
        self.assertIn("## SAT: Quality of Information", cons_clean)
        self.assertIn("Source Summary:", cons_clean)

    def test_render_mutually_exclusive_flags(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                cti_assess.main(["render", str(p), "--blind", "--light-blind"])
            self.assertEqual(cm.exception.code, 2)

    def test_project_neutral_l1_l2_and_l0_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = Path(td) / "ex"
            shutil.copytree(EXAMPLES_DIR, ex)
            p_ach = ex / "unc6201-grimbolt-attribution.json"
            rec = copy.deepcopy(cti_assess.load_record(p_ach))
            rec["reviews"] = [
                {
                    "review_id": "REV-001",
                    "reviewer": "analyst:a",
                    "reviewed_at": "2026-12-20T00:00:00Z",
                    "decision": "endorse",
                    "rationale": "secret conclusion",
                }
            ]
            rec["claim"]["title"] = "Secret Title"
            cti_assess.save_json(p_ach, rec)

            # L1 --neutral strips synthesis fields
            out_l1 = io.StringIO()
            with contextlib.redirect_stdout(out_l1):
                rc_l1 = cti_assess.main(["project", str(p_ach), "--neutral"])
            self.assertEqual(rc_l1, 0)
            p1 = json.loads(out_l1.getvalue())
            self.assertNotIn("statement", p1["claim"])
            self.assertNotIn("title", p1["claim"])
            self.assertNotIn("judgment", p1)
            self.assertNotIn("reviews", p1)

            # L2 --neutral strips ACH scores, reasoning, overrides & hydrated workpaper cells
            l2 = cti_assess.build_l2_projection(rec, p_ach, neutral=True)
            self.assertNotIn("reviews", l2)
            self.assertNotIn("skill_chain", l2["provenance"])
            ach = next(a for a in l2["sat_artifacts"] if a["technique"] == "ach")
            self.assertTrue(ach.get("_untrusted_data"))
            for h in ach["hypotheses"]:
                self.assertNotIn("inconsistency_score", h)
            wp_rows = ach["_hydrated_workpaper"]["evidence_matrix"]
            for row in wp_rows:
                self.assertNotIn("scores", row)
                self.assertNotIn("ai_reasoning", row)

            # L0 --neutral is rejected cleanly
            with contextlib.redirect_stderr(io.StringIO()):
                rc_l0 = cti_assess.main(["project", str(p_ach), "--level", "l0", "--neutral"])
            self.assertEqual(rc_l0, 1)

    def test_l2_missing_content_hash_refused_and_workpaper_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "snapshots").mkdir()
            (d / "workpapers").mkdir()
            snap = d / "snapshots" / "s.txt"
            snap.write_text("snap", encoding="utf-8")
            wp = d / "workpapers" / "shared.md"
            wp.write_text("shared", encoding="utf-8")
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["evidence"][0]["snapshot_ref"] = "snapshots/s.txt"
            rec["evidence"][0].pop("content_hash", None)
            rec_path = d / "a.json"
            cti_assess.save_json(rec_path, rec)
            with self.assertRaises(ValueError):
                cti_assess.build_l2_projection(rec, rec_path, verify_hashes=True)

            # Now attach valid hash + share workpaper between SAT and evidence -> deduped
            rec["evidence"][0]["content_hash"] = cti_assess.compute_snapshot_sha256(snap)
            rec["evidence"][0]["workpaper_ref"] = "workpapers/shared.md"
            rec["sat_artifacts"][0]["workpaper_ref"] = "workpapers/shared.md"
            l2 = cti_assess.build_l2_projection(rec, rec_path, verify_hashes=True)
            self.assertIn("_hydrated_workpaper", l2["sat_artifacts"][0])
            self.assertIn("_hydrated_workpaper_same_as", l2["evidence"][0])

    def test_strict_blind_and_neutral_hide_model_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p = d / "prov.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json"))
            rec["provenance"]["model"] = "anthropic/claude-opus-4-6"
            rec["provenance"]["reasoning_effort"] = "high"
            rec["provenance"]["model_source"] = "runtime"
            rec["provenance"]["execution_mode"] = "isolated-subagents"
            cti_assess.save_json(p, rec)

            strict_md = cti_assess.render_markdown(rec, p, blind=True)
            light_md = cti_assess.render_markdown(rec, p, blind=True, light_blind=True)
            full_md = cti_assess.render_markdown(rec, p, blind=False)
            consumer_md = cti_assess.render_markdown(rec, p, consumer=True)

            for token in ("anthropic/claude-opus-4-6", "reasoning_effort=", "model_source=", "execution_mode="):
                self.assertNotIn(token, strict_md)
                self.assertIn(token, light_md)
                self.assertIn(token, full_md)
                self.assertIn(token, consumer_md)

            # None values are never rendered
            rec_null = copy.deepcopy(rec)
            for k in ("model", "reasoning_effort", "model_source", "execution_mode"):
                rec_null["provenance"][k] = None
            full_null = cti_assess.render_markdown(rec_null, p, blind=False)
            for token in ("model=", "reasoning_effort=", "model_source=", "execution_mode="):
                self.assertNotIn(token, full_null)

            # --neutral strips model provenance at L1 and L2
            l1_n = cti_assess.build_l1_projection(rec, neutral=True)
            l2_n = cti_assess.build_l2_projection(rec, p, neutral=True)
            for proj in (l1_n, l2_n):
                for k in ("model", "reasoning_effort", "model_source", "execution_mode"):
                    self.assertNotIn(k, proj["provenance"])

    def test_tested_hypothesis_ids_blind_neutral_and_render(self) -> None:
        import ashlar_web

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p = d / "t3.json"
            cti_assess.init_assessment(p, tier=3)
            rec = cti_assess.load_record(p)
            rec["claim"]["tested_hypothesis_ids"] = ["H1", "H2"]
            cti_assess.save_json(p, rec)

            ach = next(a for a in rec["sat_artifacts"] if a["technique"] == "ach")
            h_labels = {h["id"]: h["label"] for h in ach["hypotheses"]}

            # Full render shows backticked IDs with labels joined by ∪.
            full_md = cti_assess.render_markdown(rec, p, blind=False)
            self.assertIn(
                f"**Tests Hypotheses:** `H1` ({h_labels['H1']}) ∪ `H2` ({h_labels['H2']})",
                full_md,
            )

            # Consumer render resolves labels without bare backticked IDs.
            cons_md = cti_assess.render_markdown(rec, p, consumer=True)
            self.assertIn(
                f"**Tests Hypotheses:** {h_labels['H1']} ∪ {h_labels['H2']}",
                cons_md,
            )
            self.assertNotIn("`H1`", cons_md)

            # Strict blind and light blind omit Tests Hypotheses entirely.
            strict_md = cti_assess.render_markdown(rec, p, blind=True)
            light_md = cti_assess.render_markdown(rec, p, blind=True, light_blind=True)
            self.assertNotIn("Tests Hypotheses", strict_md)
            self.assertNotIn("Tests Hypotheses", light_md)
            self.assertNotIn("tested_hypothesis_ids", strict_md)
            self.assertNotIn("tested_hypothesis_ids", light_md)

            # --neutral strips claim.tested_hypothesis_ids at L1 and L2.
            l1_n = cti_assess.build_l1_projection(rec, neutral=True)
            l2_n = cti_assess.build_l2_projection(rec, p, neutral=True)
            self.assertNotIn("tested_hypothesis_ids", l1_n["claim"])
            self.assertNotIn("tested_hypothesis_ids", l2_n["claim"])

            # ashlar_web strips claim.tested_hypothesis_ids in blind views.
            ui_strict = ashlar_web.build_ui_assessment_payload(rec, p, view="strict-blind")
            ui_light = ashlar_web.build_ui_assessment_payload(rec, p, view="light-blind")
            self.assertNotIn("tested_hypothesis_ids", ui_strict["record"]["claim"])
            self.assertNotIn("tested_hypothesis_ids", ui_light["record"]["claim"])
            self.assertNotIn("Tests Hypotheses", ui_strict["markdown"])
            self.assertNotIn("Tests Hypotheses", ui_light["markdown"])


if __name__ == "__main__":
    unittest.main()
