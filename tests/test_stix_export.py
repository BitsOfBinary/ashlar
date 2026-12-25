#!/usr/bin/env python3
"""Phase 5 regression tests: STIX 2.1 bundle export compliance."""

from __future__ import annotations

import contextlib
import copy
import io
import json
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


class TestStixExport(unittest.TestCase):
    def test_osint_only_record_uses_note_fallback_and_extension_definition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "osint-only.json"
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "virtualization-hunt-prioritization.json"))
            rec["links"] = []
            cti_assess.save_json(p, rec)
            bundle = cti_assess.export_stix_bundle(p)
        objs_by_type: dict[str, list[dict]] = {}
        for o in bundle["objects"]:
            objs_by_type.setdefault(o["type"], []).append(o)

        self.assertIn("identity", objs_by_type)
        self.assertIn("extension-definition", objs_by_type)
        self.assertIn("note", objs_by_type)
        report = objs_by_type["report"][0]
        note = objs_by_type["note"][0]

        # STIX 2.1 §4.14: report must NEVER reference itself
        self.assertNotIn(report["id"], report["object_refs"])
        self.assertIn(note["id"], report["object_refs"])
        self.assertNotIn("x_ashlar", report)

        ext_def_id = objs_by_type["extension-definition"][0]["id"]
        ext = report["extensions"][ext_def_id]
        self.assertEqual(ext["extension_type"], "property-extension")
        self.assertIn("claim_statement", ext)
        self.assertIn("ai_signal", ext)

    def test_stix_tlp_marking_utc_timestamps_external_refs_and_claim_statement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "gov.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            rec["created_at"] = "2026-12-20T12:00:00+02:00"
            rec["updated_at"] = "2026-12-20T14:00:00+02:00"
            rec["claim"]["statement"] = "Core statement preserved verbatim."
            rec["claim"]["narrative"] = "Supporting grounded narrative [E1]."
            cti_assess.save_json(p, rec)

            out_file = Path(td) / "bundle.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = cti_assess.main(["export-stix", str(p), "--output", str(out_file)])
            self.assertEqual(rc, 0)
            bundle = json.loads(out_file.read_text(encoding="utf-8"))

            report = next(o for o in bundle["objects"] if o["type"] == "report")
            marking = next(o for o in bundle["objects"] if o["type"] == "marking-definition")
            self.assertEqual(marking["name"], "TLP:GREEN")
            self.assertEqual(report["object_marking_refs"], [marking["id"]])
            self.assertEqual(report["created"], "2026-12-20T10:00:00Z")
            self.assertEqual(report["modified"], "2026-12-20T12:00:00Z")
            self.assertIn("Core statement preserved verbatim.", report["description"])
            self.assertIn("Supporting grounded narrative [E1].", report["description"])
            self.assertIn("external_references", report)

            # Relationships hash (rel_type, target_id), not list index
            rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
            self.assertTrue(rels)
            for rel in rels:
                self.assertIn(rel["target_ref"], report["object_refs"])

    def test_collection_gap_stix_export_omits_confidence(self) -> None:
        p = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
        bundle = cti_assess.export_stix_bundle(p)
        report = next(o for o in bundle["objects"] if o["type"] == "report")
        self.assertNotIn("confidence", report)

    def test_stix_export_preserves_model_provenance_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "prov.json"
            rec = copy.deepcopy(cti_assess.load_record(FIXTURES_DIR / "team-governed-resolved.json"))
            rec["provenance"]["model"] = "anthropic/claude-opus-4-6"
            rec["provenance"]["reasoning_effort"] = "high"
            rec["provenance"]["model_source"] = "runtime"
            rec["provenance"]["execution_mode"] = "isolated-subagents"
            cti_assess.save_json(p, rec)
            bundle = cti_assess.export_stix_bundle(p)
        ext_def_id = next(o["id"] for o in bundle["objects"] if o["type"] == "extension-definition")
        report = next(o for o in bundle["objects"] if o["type"] == "report")
        ext_prov = report["extensions"][ext_def_id]["provenance"]
        self.assertEqual(ext_prov["model"], "anthropic/claude-opus-4-6")
        self.assertEqual(ext_prov["reasoning_effort"], "high")
        self.assertEqual(ext_prov["model_source"], "runtime")
        self.assertEqual(ext_prov["execution_mode"], "isolated-subagents")


if __name__ == "__main__":
    unittest.main()
