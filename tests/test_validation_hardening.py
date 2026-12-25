#!/usr/bin/env python3
"""Phase 5 regression tests: schema/validator hardening, stdlib parity, citations, and ACH math."""

from __future__ import annotations

import copy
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


class TestValidationHardening(unittest.TestCase):
    def test_approval_gate_requires_matching_verified_review(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["status"] = "endorsed"
        rec["judgment"]["effective_judgment"]["set_by"] = "human-endorsed"
        rec["reviews"] = [
            {
                "review_id": "REV-001",
                "reviewer": "analyst:test",
                "reviewed_at": "2026-12-20T10:00:00Z",
                "decision": "claim-review",
                "rationale": "Claimed only, never endorsed.",
            }
        ]
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertTrue(any("endorse" in e for e in errs), errs)
        stdlib_errs = cti_assess._stdlib_schema_check(rec, p)
        self.assertTrue(any("endorse" in e for e in stdlib_errs), stdlib_errs)

        rec_amend = copy.deepcopy(rec)
        rec_amend["status"] = "amended"
        rec_amend["judgment"]["effective_judgment"]["set_by"] = "human-overridden"
        errs_a, _ = cti_assess.validate_record(rec_amend, p)
        self.assertTrue(any("amend" in e for e in errs_a), errs_a)
        stdlib_errs_a = cti_assess._stdlib_schema_check(rec_amend, p)
        self.assertTrue(any("amend" in e for e in stdlib_errs_a), stdlib_errs_a)

    def test_case_insensitive_external_tlp_uri_hygiene(self) -> None:
        p = FIXTURES_DIR / "team-governed-resolved.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["evidence"][0]["source_ref"] = "INTERNAL://telemetry/secret"
        rec["links"] = [
            {
                "relationship": "depends_on",
                "target_type": "external_uri",
                "target_id": "SIEM://saved-search/1",
            }
        ]
        rec["provenance"]["input_refs"] = ["FILE:///tmp/dossier.txt"]
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertTrue(any("INTERNAL://" in e for e in errs), errs)
        self.assertTrue(any("SIEM://" in e for e in errs), errs)
        self.assertTrue(any("FILE://" in e for e in errs), errs)

    def test_reviewed_at_fractional_seconds_and_directory_refs(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["reviews"][0]["reviewed_at"] = "2026-12-20T10:00:00.1Z"
        rec["reviews"][0].pop("audit_hash", None)
        errs, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs, [], errs)

        rec["reviews"][0]["reviewed_at"] = "2026-12-20T10:00:00.123456789Z"
        errs_ns, _ = cti_assess.validate_record(rec, p)
        self.assertEqual(errs_ns, [], errs_ns)

        with self.assertRaises(ValueError):
            cti_assess.resolve_workpaper_path(p, ".")

        bad_snap = copy.deepcopy(cti_assess.load_record(p))
        bad_snap["evidence"][0]["snapshot_ref"] = "snapshots"
        bad_snap["evidence"][0]["content_hash"] = "sha256:" + ("a" * 64)
        errs_dir, _ = cti_assess.validate_record(bad_snap, p)
        self.assertTrue(any("not found or not a file" in e for e in errs_dir), errs_dir)

    def test_binary_snapshot_preserves_cr_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src = d / "sample.bin"
            # Contains NUL byte + ASCII bytes including CRLF (\r\n) and bare CR (\r)
            raw = b"\x00header\r\nline\rdata\x00"
            src.write_bytes(raw)
            out = d / "snapshots" / "sample.bin"
            meta = cti_assess.create_snapshot(src, out, base_dir=d)
            self.assertEqual(out.read_bytes(), raw)
            self.assertEqual(cti_assess.compute_snapshot_sha256(out), meta["content_hash"])

    def test_chronology_year_zero_high_water_mark_and_coarse_lag(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        rec = copy.deepcopy(cti_assess.load_record(p))
        rec["sat_artifacts"].append(
            {
                "technique": "chronology",
                "artifact_id": "CHR-HARD",
                "events": [
                    {"id": "T1", "event_time": "2026-06-15", "event": "First", "evidence_refs": ["E1"]},
                    {"id": "T2", "event_time": "2026-06", "event": "Month-precision", "evidence_refs": ["E1"]},
                    {"id": "T3", "event_time": "2026-06-05", "event": "Before T1", "evidence_refs": ["E1"]},
                    {"id": "T4", "event_time": "0000-01", "event": "Year zero", "evidence_refs": ["E1"]},
                    {
                        "id": "T5",
                        "event_time": "2025-01",
                        "reported_at": "2026-12-01",
                        "event": "Coarse lag",
                        "evidence_refs": ["E1"],
                    },
                ],
            }
        )
        errs, warns = cti_assess.validate_record(rec, p)
        self.assertTrue(any("T4" in e and "year" in e for e in errs), errs)
        self.assertTrue(any("T3" in w and "out of chronological order" in w for w in warns), warns)
        self.assertTrue(any("T5" in w and "reporting lag" in w for w in warns), warns)

    def test_citation_pattern_ignores_ioc_cve_and_markdown_links(self) -> None:
        text = (
            "Observed evil[dot]example alongside [CVE-2026-1234], [REDACTED], [sic], "
            "and [CISA](https://cisa.gov/advisory); grounded in [E1, E2] and [E99]."
        )
        self.assertEqual(cti_assess.extract_citations(text), ["E1", "E2", "E99"])

    def test_discover_skips_hidden_dot_directories(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            obs = d / ".obsidian"
            obs.mkdir()
            (obs / "app.json").write_text("{}", encoding="utf-8")
            good = d / "a.json"
            good.write_text("{}", encoding="utf-8")
            found = cti_assess.discover_assessment_files(d)
            self.assertEqual(found, [good])

    def test_stdlib_schema_check_strict_parity(self) -> None:
        p = FIXTURES_DIR / "worked-example-assessment.json"
        base = cti_assess.load_record(p)

        bad_null_dt = copy.deepcopy(base)
        bad_null_dt["created_at"] = None
        self.assertTrue(cti_assess._stdlib_schema_check(bad_null_dt, p))

        bad_extra = copy.deepcopy(base)
        bad_extra["evidence"][0]["unknown_key"] = 123
        self.assertTrue(cti_assess._stdlib_schema_check(bad_extra, p))

        bad_req_rev = copy.deepcopy(base)
        bad_req_rev["modules_enabled"].append("team-governance")
        bad_req_rev["team_governance"] = {"required_reviewers": 0}
        self.assertTrue(cti_assess._stdlib_schema_check(bad_req_rev, p))

        bad_kac = copy.deepcopy(base)
        kac = next(a for a in bad_kac["sat_artifacts"] if a["technique"] == "kac")
        kac["assumptions"][0]["status"] = "bogus-status"
        self.assertTrue(cti_assess._stdlib_schema_check(bad_kac, p))

        bad_ext_ref = copy.deepcopy(base)
        bad_ext_ref["modules_enabled"].append("interop-stix-prov")
        bad_ext_ref["interop"] = {"external_refs": ["should-be-object"]}
        self.assertTrue(cti_assess._stdlib_schema_check(bad_ext_ref, p))

    def test_malformed_record_never_crashes_validate(self) -> None:
        p = Path("malformed.json")
        bad = {
            "schema_version": "0.1.0",
            "assessment_id": "ASM-BAD",
            "version": 1,
            "status": "ai-candidate",
            "tier": "not-an-int",
            "created_at": None,
            "modules_enabled": "bad",
            "claim": "not-a-dict",
            "decision_context": "not-a-dict",
            "evidence": ["not-a-dict"],
            "judgment": "not-a-dict",
            "provenance": "not-a-dict",
            "sat_artifacts": [{"technique": "ach", "hypotheses": [{}], "evidence_matrix": [{"human_overrides": ["x"]}]}],
            "reviews": ["not-a-dict"],
        }
        errs, _ = cti_assess.validate_record(bad, p)
        self.assertTrue(errs)

    def test_ach_sensitivity_3way_tie_all_circular_and_non_runner_up_flip(self) -> None:
        hyps3 = [
            {"id": "H1", "label": "A", "is_null_or_alternative": False},
            {"id": "H2", "label": "B", "is_null_or_alternative": False},
            {"id": "H3", "label": "Null", "is_null_or_alternative": True},
        ]
        # 3-way tie at 0 -> tied_leading has all 3, tied_runner_up is empty (no duplicate leaders)
        rows_tie = [
            {"evidence_ref": "E1", "weight": "low", "scores": {"H1": "N", "H2": "N", "H3": "N"}, "ai_reasoning": "tie"},
        ]
        sens_tie = cti_assess.compute_ach_sensitivity(hyps3, rows_tie)
        self.assertEqual(sens_tie["tied_leading_hypothesis_ids"], ["H1", "H2", "H3"])
        self.assertNotIn("tied_runner_up_hypothesis_ids", sens_tie)

        # All zero-circular rows must NOT trigger single_group_dominant
        rows_circ = [
            {
                "evidence_ref": "E1",
                "weight": "zero-circular",
                "independence_group": "g1",
                "scores": {"H1": "C", "H2": "I", "H3": "II"},
                "ai_reasoning": "echo",
            }
        ]
        sens_circ = cti_assess.compute_ach_sensitivity(hyps3, rows_circ)
        self.assertNotIn("single_group_dominant", sens_circ)

        # Non-runner-up H3 overtaken by flipping medium-weight E2 (swing=2*(1+2)=6 >= 5)
        rows_h3 = [
            {"evidence_ref": "E1", "weight": "high", "scores": {"H1": "C", "H2": "I", "H3": "N"}, "ai_reasoning": "r1"},
            {"evidence_ref": "E2", "weight": "medium", "scores": {"H1": "C", "H2": "C", "H3": "II"}, "ai_reasoning": "r2"},
            {"evidence_ref": "E3", "weight": "low", "scores": {"H1": "N", "H2": "I", "H3": "I"}, "ai_reasoning": "r3"},
        ]
        sens_h3 = cti_assess.compute_ach_sensitivity(hyps3, rows_h3)
        self.assertIn("E2", sens_h3["pivotal_evidence_refs"])

    def test_unique_source_mixed_group_and_audit_hash_gap(self) -> None:
        rec = {
            "evidence": [
                {"id": "E1", "source_ref": "https://example.com/a", "summary": "first"},
                {
                    "id": "E2",
                    "source_ref": "https://example.com/a#p2",
                    "source_group": "vendor-a",
                    "summary": "second",
                },
            ]
        }
        self.assertEqual(cti_assess.compute_unique_source_count(rec), 1)

        # Missing intermediate audit_hash breaks chain continuity
        p = FIXTURES_DIR / "team-governed-resolved.json"
        tampered = copy.deepcopy(cti_assess.load_record(p))
        rev3 = {
            "review_id": "REV-003",
            "reviewer": "lead:c",
            "reviewed_at": "2026-12-22T00:00:00Z",
            "decision": "claim-review",
            "rationale": "Third review after gap.",
        }
        rev3["audit_hash"] = cti_assess.compute_review_audit_hash(tampered, rev3, tampered["reviews"][-1]["audit_hash"])
        tampered["reviews"].append(rev3)
        tampered["reviews"][1].pop("audit_hash", None)
        errs, _ = cti_assess.validate_record(tampered, p)
        self.assertTrue(any("breaking audit chain continuity" in e for e in errs), errs)

    def test_offloaded_ach_workpaper_requires_reasoning_and_override_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            wp_dir = d / "workpapers"
            wp_dir.mkdir()
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "tier3-contested-attribution.json"))
            ach = next(a for a in rec["sat_artifacts"] if a["technique"] == "ach")
            wp_data = cti_assess.load_json(FIXTURES_DIR / ach["workpaper_ref"])
            wp_data["evidence_matrix"][0]["ai_reasoning"] = ""
            wp_data["evidence_matrix"][0]["human_overrides"] = [
                {"hypothesis_id": "H1", "new_score": "I"}
            ]
            wp_path = wp_dir / Path(ach["workpaper_ref"]).name
            cti_assess.save_json(wp_path, wp_data)
            rec_path = d / "t3.json"
            cti_assess.save_json(rec_path, rec)
            errs, _ = cti_assess.validate_record(rec, rec_path)
            self.assertTrue(any("ai_reasoning" in e for e in errs), errs)
            self.assertTrue(any("previous_score" in e for e in errs), errs)

    def test_evidence_tlp_validation_and_non_downgrade_ceiling(self) -> None:
        p = FIXTURES_DIR / "team-governed-resolved.json"
        base = cti_assess.load_record(p)

        # 1. Valid TLP 2.0 values + null pass jsonschema and stdlib fallback
        for tlp_val in ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", None):
            rec = copy.deepcopy(base)
            rec["team_governance"]["dissemination_clearance"] = "internal-draft"
            rec["evidence"][0]["tlp"] = tlp_val
            errs, _ = cti_assess.validate_record(rec, p)
            self.assertEqual(errs, [], (tlp_val, errs))
            saved_js = cti_assess.jsonschema
            try:
                cti_assess.jsonschema = None
                errs_s, _ = cti_assess.validate_record(rec, p)
                self.assertEqual(errs_s, [], (tlp_val, errs_s))
            finally:
                cti_assess.jsonschema = saved_js

        # Invalid TLP value fails both jsonschema and stdlib fallback
        bad_tlp = copy.deepcopy(base)
        bad_tlp["evidence"][0]["tlp"] = "TLP:WHITE"
        errs_bad, _ = cti_assess.validate_record(bad_tlp, p)
        self.assertTrue(errs_bad, "Expected invalid TLP:WHITE to fail schema validation")
        saved_js = cti_assess.jsonschema
        try:
            cti_assess.jsonschema = None
            errs_bad_s, _ = cti_assess.validate_record(bad_tlp, p)
            self.assertTrue(errs_bad_s, "Expected invalid TLP:WHITE to fail stdlib validation")
        finally:
            cti_assess.jsonschema = saved_js

        # 2. Non-downgrade hard errors across TLP levels
        for clearance, ev_tlp in (
            ("external-tlp-green", "TLP:AMBER"),
            ("external-tlp-amber", "TLP:AMBER+STRICT"),
            ("external-tlp-amber-strict", "TLP:RED"),
        ):
            rec = copy.deepcopy(base)
            rec["team_governance"]["dissemination_clearance"] = clearance
            rec["evidence"][0]["tlp"] = ev_tlp
            errs, _ = cti_assess.validate_record(rec, p)
            self.assertTrue(any("downgrades" in e for e in errs), (clearance, ev_tlp, errs))

        # 3. Matching or more-restrictive external clearance passes (using https:// URIs)
        ok_rec = copy.deepcopy(base)
        ok_rec["team_governance"]["dissemination_clearance"] = "external-tlp-amber"
        ok_rec["evidence"][0]["source_ref"] = "https://example.org/report-1"
        ok_rec["evidence"][0]["tlp"] = "TLP:GREEN"
        if len(ok_rec["evidence"]) > 1:
            ok_rec["evidence"][1]["source_ref"] = "https://example.org/report-2"
            ok_rec["evidence"][1]["tlp"] = "TLP:AMBER"
        for ev in ok_rec["evidence"]:
            if str(ev.get("source_ref") or "").startswith(cti_assess.NON_EXTERNAL_URI_PREFIXES):
                ev["source_ref"] = f"https://example.org/{ev['id']}"
        ok_rec["links"] = []
        ok_rec["collection_gaps"] = []
        ok_rec["provenance"]["input_refs"] = []
        for art in ok_rec.get("sat_artifacts") or []:
            if art.get("technique") == "indicators-signposts":
                for sp in art.get("signposts") or []:
                    sp["query_or_monitor_ref"] = None
        errs_ok, _ = cti_assess.validate_record(ok_rec, p)
        self.assertEqual(errs_ok, [], errs_ok)

        # 4. org-wide + TLP:RED emits warning (no error)
        org_rec = copy.deepcopy(base)
        org_rec["team_governance"]["dissemination_clearance"] = "org-wide"
        org_rec["evidence"][0]["tlp"] = "TLP:RED"
        errs_org, warns_org = cti_assess.validate_record(org_rec, p)
        self.assertEqual(errs_org, [], errs_org)
        self.assertTrue(any("TLP:RED" in w and "org-wide" in w for w in warns_org), warns_org)

        # 5. render_markdown(--blind) displays TLP tag and project(l2, --neutral) preserves it
        vis_rec = copy.deepcopy(base)
        vis_rec["evidence"][0]["tlp"] = "TLP:AMBER"
        md_blind = cti_assess.render_markdown(vis_rec, p, blind=True)
        self.assertIn("TLP:AMBER", md_blind)
        proj = cti_assess.build_l2_projection(vis_rec, p, neutral=True)
        self.assertEqual(proj["evidence"][0]["tlp"], "TLP:AMBER")

    def test_model_provenance_schema_stdlib_and_hygiene_warnings(self) -> None:
        base = cti_assess.load_record(FIXTURES_DIR / "worked-example-assessment.json")
        p = FIXTURES_DIR / "worked-example-assessment.json"

        # 1. Valid optional model-provenance fields pass both jsonschema and stdlib fallback
        good = copy.deepcopy(base)
        good["provenance"]["model"] = "anthropic/claude-opus-4-6"
        good["provenance"]["reasoning_effort"] = "high"
        good["provenance"]["model_source"] = "runtime"
        good["provenance"]["execution_mode"] = "isolated-subagents"
        errs_js, warns_js = cti_assess.validate_record(good, p)
        self.assertEqual(errs_js, [], errs_js)
        self.assertFalse(any("provenance." in w for w in warns_js), warns_js)

        with unittest.mock.patch.object(cti_assess, "jsonschema", None):
            errs_std, warns_std = cti_assess.validate_record(good, p)
            self.assertEqual(errs_std, [], errs_std)
            self.assertFalse(any("provenance." in w for w in warns_std), warns_std)

        # 2. Invalid enums rejected in both jsonschema and stdlib validator
        for field, bad_val in (
            ("reasoning_effort", "turbo"),
            ("model_source", "guessed"),
            ("execution_mode", "magic"),
        ):
            bad = copy.deepcopy(good)
            bad["provenance"][field] = bad_val
            errs_b, _ = cti_assess.validate_record(bad, p)
            self.assertTrue(errs_b, f"Expected error for {field}={bad_val}")
            with unittest.mock.patch.object(cti_assess, "jsonschema", None):
                errs_bs, _ = cti_assess.validate_record(bad, p)
                self.assertTrue(errs_bs, f"Expected stdlib error for {field}={bad_val}")

        # 3. Soft warnings for placeholder model strings (must not trigger on real/fixture names)
        for placeholder in ("subagent", "subagent-r2", "llm", "auto", "unknown"):
            ph = copy.deepcopy(base)
            ph["provenance"]["model"] = placeholder
            errs_ph, warns_ph = cti_assess.validate_record(ph, p)
            self.assertEqual(errs_ph, [], errs_ph)
            self.assertTrue(any("generic placeholder" in w for w in warns_ph), (placeholder, warns_ph))

        for real_name in ("example-llm-model-id", "example-reasoning-model-2026", "anthropic/claude-opus-4-6"):
            rn = copy.deepcopy(base)
            rn["provenance"]["model"] = real_name
            rn["provenance"]["reasoning_effort"] = None
            rn["provenance"]["model_source"] = None
            rn["provenance"]["execution_mode"] = None
            _, warns_rn = cti_assess.validate_record(rn, p)
            self.assertFalse(any("generic placeholder" in w for w in warns_rn), (real_name, warns_rn))

        # 4. null model on ai-candidate emits no model-provenance warnings
        null_rec = copy.deepcopy(base)
        null_rec["provenance"]["model"] = None
        null_rec["provenance"]["reasoning_effort"] = None
        null_rec["provenance"]["model_source"] = None
        null_rec["provenance"]["execution_mode"] = None
        errs_n, warns_n = cti_assess.validate_record(null_rec, p)
        self.assertEqual(errs_n, [], errs_n)
        self.assertFalse(
            any("placeholder" in w or "human-only" in w or "model_source" in w for w in warns_n),
            warns_n,
        )

        # 5. Inconsistent combos emit soft warnings
        hum = copy.deepcopy(base)
        hum["status"] = "human-authored"
        hum["provenance"]["author_type"] = "human"
        hum["provenance"]["model"] = "anthropic/claude-opus-4-6"
        hum["provenance"]["reasoning_effort"] = "high"
        hum["judgment"]["ai_judgment"] = None
        hum["judgment"]["effective_judgment"]["set_by"] = "human-authored"
        errs_h, warns_h = cti_assess.validate_record(hum, p)
        self.assertEqual(errs_h, [], errs_h)
        self.assertTrue(any("human-authored records" in w for w in warns_h), warns_h)

        ai_hm = copy.deepcopy(base)
        ai_hm["provenance"]["author_type"] = "ai"
        ai_hm["provenance"]["execution_mode"] = "human-only"
        _, warns_hm = cti_assess.validate_record(ai_hm, p)
        self.assertTrue(any("human-only" in w for w in warns_hm), warns_hm)

        ms_only = copy.deepcopy(base)
        ms_only["provenance"]["model"] = None
        ms_only["provenance"]["reasoning_effort"] = None
        ms_only["provenance"]["model_source"] = "runtime"
        _, warns_ms = cti_assess.validate_record(ms_only, p)
        self.assertTrue(any("model_source='runtime'" in w for w in warns_ms), warns_ms)


if __name__ == "__main__":
    unittest.main()
