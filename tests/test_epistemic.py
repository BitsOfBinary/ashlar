#!/usr/bin/env python3
"""Unit and integration tests for the standalone epistemic (.epi) verifier and Ashlar adapter."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
EXAMPLES_DIR = BASE_DIR / "examples"

sys.path.insert(0, str(SCRIPTS_DIR))

import ashlar_epistemic  # noqa: E402
import ashlar_web  # noqa: E402
import cti_assess  # noqa: E402
import epistemic  # noqa: E402
from epistemic import __main__ as epistemic_cli  # noqa: E402

ASM_002_EPI = """\
import cti

assessment ASM_2026_002 (id: "ASM-2026-002", clearance: Clearance.external_tlp_clear, corroboration_gap_documented: true) {
  source GTIG (group: "gtig-mandiant")
  source DOJ  (group: "us-doj", baseline_only: true)

  evidence E1 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2025-09)
  evidence E2 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2025-09-24)
  evidence E3 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR, time: 2024-06..2026-02)
  evidence E4 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E5 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E6 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E7 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E8 from GTIG (grade: Admiralty.B2, tlp: TLP.CLEAR)
  evidence E9 from DOJ  (grade: Admiralty.B2, tlp: TLP.CLEAR)

  event T_zero_day   (time: 2024-06..2024-09, evidence: [E3])
  event T_brickstorm (time: 2025-09-24,       evidence: [E2])
  event T_grimbolt   (time: 2025-09,          evidence: [E1])
  constraint T_zero_day precedes T_grimbolt

  partition Attribution {
    H1_direct_evolution,
    H2_shared_quartermaster,
    H3_opportunistic_leak
  }

  assert prob(H3_opportunistic_leak)   in PHIA.remote_chance
  assert prob(H1_direct_evolution)     in PHIA.realistic_possibility
  assert prob(H2_shared_quartermaster) in PHIA.realistic_possibility

  assumption A1 (prob: PHIA.realistic_possibility, fragility: Fragility.high, status: unverified)
  assumption A2 (prob: PHIA.realistic_possibility, fragility: Fragility.medium, status: unverified)
  assumption A3 (prob: PHIA.likely, fragility: Fragility.medium, status: unverified)

  claim Lead_Attribution
    given H1_direct_evolution
    => (prob: PHIA.realistic_possibility, confidence: Confidence.low)
}
"""

ASM_003_DISJUNCTIVE_EPI = """\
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

  claim Prioritize_GhostNIC_Controls
    given (ASM_2026_002.H1_direct_evolution | ASM_2026_002.H2_shared_quartermaster)
          & ASM_2026_002.A3
          & A1
    => (prob: PHIA.likely, confidence: Confidence.low)
}
"""


class TestEpistemicStandaloneKernel(unittest.TestCase):
    """Standalone kernel tests verifying zero dependency on Ashlar/cti_assess."""

    def test_parser_comments_intervals_and_caret_error(self) -> None:
        prog = epistemic.parse_text(
            """
            /* Multi-line
               comment */
            import cti
            assessment Demo {
              source S1 (group: "g1")
              evidence E1 from S1 (grade: Admiralty.A1, tlp: TLP.CLEAR)
              partition P { H1, H2 }
              assert prob(H1) in (1/4, 3/5]
              claim C given H1 & !H2 | (H1 -> H2) => (prob: PHIA.realistic_possibility, confidence: Confidence.low)
            }
            """,
            filename="demo.epi",
        )
        self.assertEqual(len(prog.assessments), 1)
        pa = prog.assessments[0].prob_asserts[0]
        self.assertEqual(pa.target.lo, Fraction(1, 4))
        self.assertEqual(pa.target.hi, Fraction(3, 5))
        self.assertTrue(pa.target.lo_open)
        self.assertFalse(pa.target.hi_open)

        with self.assertRaises(epistemic.ParseError) as cm:
            epistemic.parse_text("assessment Bad {\n  unknown_stmt foo\n}\n", filename="bad.epi")
        self.assertIn("bad.epi:2:3", str(cm.exception))
        self.assertIn("^", str(cm.exception))

    def test_credal_disjunctive_proof_and_upper_bound_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p002 = d / "ASM_2026_002.epi"
            p002.write_text(ASM_002_EPI, encoding="utf-8")

            prog002 = epistemic.parse_file(p002)
            rep002 = epistemic.verify_program(prog002, search_paths=[d])
            self.assertTrue(rep002.ok, rep002.format_text())
            self.assertEqual(rep002.summaries["ASM_2026_002"].independent_groups, ("gtig-mandiant",))

            # Disjunctive (H1 | H2) & A3 & A1 admits PHIA.likely [0.55, 0.75]
            prog003 = epistemic.parse_text(ASM_003_DISJUNCTIVE_EPI, filename="ASM_2026_003.epi")
            rep003 = epistemic.verify_program(prog003, search_paths=[d])
            self.assertTrue(rep003.ok, rep003.format_text())
            cb = rep003.summaries["ASM_2026_003"].claim_bounds["Prioritize_GhostNIC_Controls"]
            self.assertEqual(cb["method"], "exact-simplex")
            self.assertEqual(cb["feasible_interval"]["hi"], 0.75)

            # Replacing (H1 | H2) with H1 alone MUST fail with CREDAL_UPPER_BOUND (< 0.50)
            bad_003 = ASM_003_DISJUNCTIVE_EPI.replace(
                "(ASM_2026_002.H1_direct_evolution | ASM_2026_002.H2_shared_quartermaster)",
                "ASM_2026_002.H1_direct_evolution",
            )
            rep_bad = epistemic.verify_program(
                epistemic.parse_text(bad_003, filename="bad_003.epi"), search_paths=[d]
            )
            self.assertFalse(rep_bad.ok)
            self.assertTrue(any(e.code == "CREDAL_UPPER_BOUND" for e in rep_bad.errors), rep_bad.errors)

    def test_shared_atom_correlation_equivalence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "ASM_2026_002.epi").write_text(ASM_002_EPI, encoding="utf-8")
            dist_a = """
            import cti
            use ASM_2026_002
            assessment EqA {
              source GTIG (group: "gtig-mandiant")
              evidence E1 from GTIG (tlp: TLP.CLEAR)
              assumption A1 (prob: PHIA.likely, fragility: Fragility.medium, status: unverified)
              claim C given (ASM_2026_002.H1_direct_evolution | ASM_2026_002.H2_shared_quartermaster) & A1
                => (prob: PHIA.likely, confidence: Confidence.low)
            }
            """
            dist_b = dist_a.replace(
                "(ASM_2026_002.H1_direct_evolution | ASM_2026_002.H2_shared_quartermaster) & A1",
                "(ASM_2026_002.H1_direct_evolution & A1) | (ASM_2026_002.H2_shared_quartermaster & A1)",
            )
            ra = epistemic.verify_program(epistemic.parse_text(dist_a), search_paths=[d])
            rb = epistemic.verify_program(epistemic.parse_text(dist_b), search_paths=[d])
            self.assertTrue(ra.ok, ra.format_text())
            self.assertTrue(rb.ok, rb.format_text())
            self.assertEqual(
                ra.summaries["EqA"].claim_bounds["C"]["feasible_interval"],
                rb.summaries["EqA"].claim_bounds["C"]["feasible_interval"],
            )

    def test_partition_infeasible_sum_rejected(self) -> None:
        prog = epistemic.parse_text(
            """
            import cti
            assessment BadPart {
              source S1 (group: "g1")
              evidence E1 from S1 (tlp: TLP.CLEAR)
              partition P { H1, H2 }
              assert prob(H1) in PHIA.unlikely
              assert prob(H2) in PHIA.unlikely
              claim C given H1 => (prob: PHIA.unlikely, confidence: Confidence.low)
            }
            """
        )
        rep = epistemic.verify_program(prog)
        self.assertFalse(rep.ok)
        self.assertTrue(any(e.code == "CREDAL_PREMISE_UNSAT" for e in rep.errors), rep.errors)

    def test_lineage_cycles_single_source_ceilings_and_first_party(self) -> None:
        # Direct cycle + circular diagnostic error
        cyc_prog = epistemic.parse_text(
            """
            import cti
            assessment Cyc {
              source S1 (group: "g1")
              evidence E1 from S1 (derived_from: [E2], diagnostic: true)
              evidence E2 from S1 (derived_from: [E1], diagnostic: false)
              claim C => (prob: PHIA.likely, confidence: Confidence.low)
            }
            """
        )
        cyc_rep = epistemic.verify_program(cyc_prog)
        self.assertFalse(cyc_rep.ok)
        codes = {e.code for e in cyc_rep.errors}
        self.assertIn("LINEAGE_CYCLE", codes)
        self.assertIn("CIRCULAR_DIAGNOSTIC", codes)

        # Single external group blocks moderate (without waiver) and blocks high (even with waiver)
        base_tpl = """
        import cti
        assessment Single ({hdr}) {{
          source VendorA (group: "vendor-a")
          evidence E1 from VendorA (tlp: TLP.CLEAR)
          evidence E2 from VendorA (tlp: TLP.CLEAR)
          claim C => (prob: PHIA.likely, confidence: Confidence.{conf})
        }}
        """
        r_mod = epistemic.verify_program(epistemic.parse_text(base_tpl.format(hdr='id: "S"', conf="moderate")))
        self.assertFalse(r_mod.ok)
        self.assertTrue(any(e.code == "CONFIDENCE_CEILING_VIOLATION" for e in r_mod.errors))

        r_waived = epistemic.verify_program(
            epistemic.parse_text(
                base_tpl.format(hdr='id: "S", corroboration_gap_documented: true', conf="moderate")
            )
        )
        self.assertTrue(r_waived.ok, r_waived.format_text())

        r_high = epistemic.verify_program(
            epistemic.parse_text(
                base_tpl.format(hdr='id: "S", corroboration_gap_documented: true', conf="high")
            )
        )
        self.assertFalse(r_high.ok)

        # First-party source exempts single-source ceiling
        r_fp = epistemic.verify_program(
            epistemic.parse_text(
                """
                import cti
                assessment FirstParty {
                  source InternalEDR (group: "internal-edr", first_party: true)
                  evidence E1 from InternalEDR (tlp: TLP.AMBER, verified: true)
                  claim C => (prob: PHIA.likely, confidence: Confidence.high)
                }
                """
            )
        )
        self.assertTrue(r_fp.ok, r_fp.format_text())

    def test_invalidated_and_high_fragility_assumptions(self) -> None:
        prog_inv = epistemic.parse_text(
            """
            import cti
            assessment InvA {
              source S1 (group: "g1")
              source S2 (group: "g2")
              evidence E1 from S1
              evidence E2 from S2
              assumption A1 (fragility: Fragility.medium, status: invalidated)
              claim C given A1 => (prob: PHIA.likely, confidence: Confidence.moderate)
            }
            """
        )
        rep_inv = epistemic.verify_program(prog_inv)
        self.assertFalse(rep_inv.ok)
        self.assertTrue(any(e.code == "INVALIDATED_ASSUMPTION" for e in rep_inv.errors))

        prog_hi = epistemic.parse_text(
            """
            import cti
            assessment HiFrag {
              source S1 (group: "g1")
              source S2 (group: "g2")
              evidence E1 from S1
              evidence E2 from S2
              assumption A1 (fragility: Fragility.high, status: unverified)
              claim C given A1 => (prob: PHIA.likely, confidence: Confidence.high)
            }
            """
        )
        rep_hi = epistemic.verify_program(prog_hi)
        self.assertFalse(rep_hi.ok)
        self.assertTrue(any(e.code == "CONFIDENCE_CEILING_VIOLATION" for e in rep_hi.errors))

    def test_temporal_stn_alibi_and_when_block(self) -> None:
        bad_temp = epistemic.parse_text(
            """
            import cti
            assessment BadTime {
              source S1 (group: "g1")
              evidence E1 from S1
              event T_exploit (time: 2024-Q1, evidence: [E1])
              event T_vuln    (time: 2024-08, evidence: [E1])
              constraint T_vuln before T_exploit
              claim C => (prob: PHIA.likely, confidence: Confidence.low)
            }
            """
        )
        rep = epistemic.verify_program(bad_temp)
        self.assertFalse(rep.ok)
        self.assertTrue(any(e.code == "TEMPORAL_UNSAT" for e in rep.errors), rep.errors)

        # Conditional hypothesis refutation: claiming H1 errors, claiming H2 passes with warning
        cond_tpl = """
        import cti
        assessment CondTime {{
          source S1 (group: "g1")
          evidence E1 from S1
          event T_compile (time: 2025-05, evidence: [E1])
          event T_deploy  (time: 2025-01, evidence: [E1])
          partition P {{ H1, H2 }}
          when H1 {{
            constraint T_compile precedes T_deploy
          }}
          claim C given {target} => (prob: PHIA.realistic_possibility, confidence: Confidence.low)
        }}
        """
        r_h1 = epistemic.verify_program(epistemic.parse_text(cond_tpl.format(target="H1")))
        self.assertFalse(r_h1.ok)
        self.assertTrue(any(e.code == "TEMPORAL_HYPOTHESIS_UNSAT" for e in r_h1.errors))

        r_h2 = epistemic.verify_program(epistemic.parse_text(cond_tpl.format(target="H2")))
        self.assertTrue(r_h2.ok, r_h2.format_text())
        self.assertTrue(any(w.code == "TEMPORAL_HYPOTHESIS_REFUTED" for w in r_h2.warnings))

    def test_tlp_lattice_and_external_uri_flow(self) -> None:
        bad_tlp = epistemic.parse_text(
            """
            import cti
            assessment LeakTLP (clearance: Clearance.external_tlp_clear) {
              source S1 (group: "g1")
              evidence E1 from S1 (tlp: TLP.AMBER)
              claim C => (prob: PHIA.likely, confidence: Confidence.low)
            }
            """
        )
        rep = epistemic.verify_program(bad_tlp)
        self.assertFalse(rep.ok)
        self.assertTrue(any(e.code == "LATTICE_FLOW_VIOLATION" for e in rep.errors))

        bad_ext = epistemic.parse_text(
            """
            import cti
            assessment LeakURI (clearance: Clearance.external_tlp_green) {
              source S1 (group: "g1")
              evidence E1 from S1 (tlp: TLP.GREEN, external_uri: false)
              claim C => (prob: PHIA.likely, confidence: Confidence.low)
            }
            """
        )
        rep_ext = epistemic.verify_program(bad_ext)
        self.assertFalse(rep_ext.ok)
        self.assertTrue(any(e.code == "EXTERNAL_CLEARANCE_URI_VIOLATION" for e in rep_ext.errors))

    def test_standalone_cli_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "ok.epi"
            fp.write_text(ASM_002_EPI, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = epistemic_cli.main(["check", str(fp), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertIn("ASM_2026_002", payload["assessments"])


class TestAshlarEpistemicIntegration(unittest.TestCase):
    """Integration tests between Ashlar JSON records, CLI, blind review, and .epi workpapers."""

    def test_verify_examples_formal_and_auto_lower(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cti_assess.main(["verify", str(EXAMPLES_DIR), "--format", "json"])
        self.assertEqual(rc, 0, out.getvalue())
        res = json.loads(out.getvalue())
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["count"], 8)
        formal_ids = {i["assessment_id"] for i in res["items"] if i["mode"] == "formal-workpaper"}
        auto_ids = [i["assessment_id"] for i in res["items"] if i["mode"] == "auto-lowered"]
        self.assertEqual(formal_ids, {"ASM-2026-002", "ASM-2026-003", "ASM-2026-004"})
        self.assertEqual(len(auto_ids), 5)

    def test_export_sync_validate_drift_and_human_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            shutil.copytree(EXAMPLES_DIR, ws)
            p002 = ws / "unc6201-grimbolt-attribution.json"
            p003 = ws / "virtualization-hunt-prioritization.json"
            wp_dir = ws / "workpapers"
            wp_dir.mkdir(exist_ok=True)
            epi002 = wp_dir / "ASM-2026-002.epi"
            epi003 = wp_dir / "ASM-2026-003.epi"

            # Export starter .epi via CLI (overwrite existing example workpaper in temp copy)
            with contextlib.redirect_stdout(io.StringIO()):
                rc_exp = cti_assess.main(["export-epi", str(p002), "--out", str(epi002), "--force"])
            self.assertEqual(rc_exp, 0)
            self.assertTrue(epi002.is_file())

            # Sync exported .epi onto ASM-2026-002 and validate
            with contextlib.redirect_stdout(io.StringIO()):
                rc_sync2 = cti_assess.main(["sync-epi", str(epi002), "--assessment", str(p002)])
            self.assertEqual(rc_sync2, 0)
            rec002 = cti_assess.load_record(p002)
            self.assertEqual(rec002["provenance"]["formal_workpaper_ref"], "workpapers/ASM-2026-002.epi")
            errs2, warns2 = cti_assess.validate_record(rec002, p002)
            self.assertEqual(errs2, [], errs2)
            self.assertEqual(warns2, [], warns2)

            # Attach formal disjunctive ASM-2026-002 & ASM-2026-003 .epi workpapers
            epi002.write_text(ASM_002_EPI, encoding="utf-8")
            epi003.write_text(ASM_003_DISJUNCTIVE_EPI, encoding="utf-8")
            # Ensure JSON has all evidence IDs matching ASM_002_EPI (E1..E9 already exist in p002)
            summary3, s_errs3, _ = ashlar_epistemic.sync_epi_to_assessment(epi003, p003)
            self.assertEqual(s_errs3, [], s_errs3)
            self.assertEqual(summary3["formal_workpaper_ref"], "workpapers/ASM-2026-003.epi")

            # Upstream assumption A3 is kept in links[]; upstream hypotheses H1/H2 are NOT fabricated as assumption links
            synced3 = cti_assess.load_record(p003)
            assumption_targets = [
                lk["target_id"]
                for lk in synced3.get("links") or []
                if lk.get("relationship") == "depends_on" and lk.get("target_type") == "assumption"
            ]
            self.assertEqual(assumption_targets, ["ASM-2026-002#A3"])

            # Drift check: altering ai_judgment probability triggers validate error
            drifted = copy.deepcopy(synced3)
            drifted["judgment"]["ai_judgment"]["estimative_probability"] = "highly-likely"
            drifted_errs, _ = cti_assess.validate_record(drifted, p003)
            self.assertTrue(any("ai_judgment.estimative_probability" in e for e in drifted_errs), drifted_errs)

            # Drift check: dropping depends_on assumption link triggers error only for A3, not H1/H2
            no_link = copy.deepcopy(synced3)
            no_link["links"] = []
            nl_errs, _ = cti_assess.validate_record(no_link, p003)
            self.assertTrue(any("ASM_2026_002.A3" in e and "depends_on assumption link" in e for e in nl_errs), nl_errs)
            self.assertFalse(any("H1_direct_evolution" in e or "H2_shared_quartermaster" in e for e in nl_errs), nl_errs)

            # Drift check: dropping both links[] and evidence[] upstream references triggers hypothesis reference error
            no_ref = copy.deepcopy(no_link)
            for ev in no_ref.get("evidence") or []:
                if ev.get("id") == "E1":
                    ev["source_ref"] = "https://example.com/unrelated"
                    ev.get("source_grading", {}).pop("derived_from", None)
            nr_errs, _ = cti_assess.validate_record(no_ref, p003)
            self.assertTrue(any("references upstream hypothesis" in e for e in nr_errs), nr_errs)

            # Human override (amend) succeeds with non-blocking warning instead of blocking human authority
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_rev = cti_assess.main(
                    [
                        "review",
                        str(p003),
                        "--decision",
                        "amend",
                        "--reviewer",
                        "analyst:lead",
                        "--rationale",
                        "Override likelihood after internal inventory verification.",
                        "--verified-evidence",
                        "all",
                        "--reviewed-assumptions",
                        "all",
                        "--phia",
                        "highly-likely",
                        "--confidence",
                        "low",
                    ]
                )
            self.assertEqual(rc_rev, 0)
            rec003_am = cti_assess.load_record(p003)
            am_errs, am_warns = cti_assess.validate_record(rec003_am, p003)
            self.assertEqual(am_errs, [], am_errs)
            self.assertTrue(any("human-overridden" in w for w in am_warns), am_warns)

    def test_blind_neutral_eval_and_supersede_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            shutil.copytree(EXAMPLES_DIR, ws)
            p002 = ws / "unc6201-grimbolt-attribution.json"
            wp_dir = ws / "workpapers"
            epi_path = wp_dir / "ASM-2026-002.epi"
            epi_path.write_text(ASM_002_EPI, encoding="utf-8")
            _, s_errs, _ = ashlar_epistemic.sync_epi_to_assessment(epi_path, p002)
            self.assertEqual(s_errs, [], s_errs)
            rec = cti_assess.load_record(p002)

            # Strict blind, light blind, consumer, and neutral projections hide formal_workpaper_ref
            fwp_str = "workpapers/ASM-2026-002.epi"
            self.assertIn(fwp_str, cti_assess.render_markdown(rec, p002, blind=False))
            self.assertNotIn(fwp_str, cti_assess.render_markdown(rec, p002, blind=True))
            self.assertNotIn(fwp_str, cti_assess.render_markdown(rec, p002, blind=True, light_blind=True))
            self.assertNotIn(fwp_str, cti_assess.render_markdown(rec, p002, consumer=True))

            l1_n = cti_assess.build_l1_projection(rec, neutral=True)
            l2_n = cti_assess.build_l2_projection(rec, p002, neutral=True)
            l2_full = cti_assess.build_l2_projection(rec, p002, neutral=False)
            self.assertNotIn("formal_workpaper_ref", l1_n["provenance"])
            self.assertNotIn("formal_workpaper_ref", l2_n["provenance"])
            self.assertNotIn("_hydrated_formal_workpaper", l2_n["provenance"])
            self.assertIn("_hydrated_formal_workpaper", l2_full["provenance"])
            self.assertTrue(l2_full["provenance"]["_formal_workpaper_untrusted_data"])

            for v_name in ("strict-blind", "light-blind", "consumer"):
                ui_p = ashlar_web.build_ui_assessment_payload(rec, p002, view=v_name, base_dir=ws)
                self.assertNotIn("formal_workpaper_ref", ui_p["record"]["provenance"])
            ui_full = ashlar_web.build_ui_assessment_payload(rec, p002, view="full", base_dir=ws)
            self.assertEqual(ui_full["record"]["provenance"]["formal_workpaper_ref"], fwp_str)

            # Eval does NOT mark referenced .epi as orphaned, DOES mark unreferenced .epi
            ev_res = cti_assess.evaluate_assessments(ws)
            self.assertNotIn("workpapers/ASM-2026-002.epi", ev_res["orphaned_workpapers"])
            stray = wp_dir / "stray.epi"
            stray.write_text("import cti\n", encoding="utf-8")
            ev_res2 = cti_assess.evaluate_assessments(ws)
            self.assertIn("workpapers/stray.epi", ev_res2["orphaned_workpapers"])
            stray.unlink()

            # Supersede dry-run and live clone .epi workpaper cleanly
            out_v2 = ws / "unc6201-grimbolt-attribution-v2.json"
            dry_sum, dry_errs, _ = cti_assess.supersede_record(
                p002, out_path=out_v2, reviewer="analyst:lead", rationale="New intel.", dry_run=True
            )
            self.assertEqual(dry_errs, [], dry_errs)
            self.assertFalse(dry_sum["saved"])
            self.assertFalse((wp_dir / "ASM-2026-002-v2.epi").exists())

            live_sum, live_errs, _ = cti_assess.supersede_record(
                p002, out_path=out_v2, reviewer="analyst:lead", rationale="New intel.", dry_run=False
            )
            self.assertEqual(live_errs, [], live_errs)
            self.assertTrue(live_sum["saved"])
            self.assertTrue((wp_dir / "ASM-2026-002-v2.epi").is_file())
            v2_rec = cti_assess.load_record(out_v2)
            self.assertEqual(v2_rec["provenance"]["formal_workpaper_ref"], "workpapers/ASM-2026-002-v2.epi")


if __name__ == "__main__":
    unittest.main()
