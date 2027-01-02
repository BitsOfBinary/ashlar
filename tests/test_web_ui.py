#!/usr/bin/env python3
"""Tests for Ashlar local HTML workbench (`serve`) and static exporter (`export-html`)."""

from __future__ import annotations

import contextlib
import copy
import http.client
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
EXAMPLES_DIR = BASE_DIR / "examples"

sys.path.insert(0, str(SCRIPTS_DIR))
import ashlar_web  # noqa: E402
import cti_assess  # noqa: E402


def _http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    # Use direct http.client so HTTP(S)_PROXY env vars never intercept localhost test traffic.
    host_port = base_url.split("://", 1)[1]
    host, port_s = host_port.rsplit(":", 1)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if data is not None and "Content-Type" not in req_headers:
        req_headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection(host, int(port_s), timeout=10)
    try:
        conn.request(method, path, body=data, headers=req_headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


class _ServerTestBase(unittest.TestCase):
    def _start_server(
        self,
        directory: Path,
        *,
        read_only: bool = False,
        allow_writes: bool = False,
    ) -> tuple[Any, str, dict[str, Any]]:
        srv, ctx = ashlar_web.create_server(
            directory,
            host="127.0.0.1",
            port=0,
            read_only=read_only,
            allow_writes=allow_writes,
        )
        raw_host, port = srv.server_address[:2]
        host = raw_host.decode("utf-8", errors="replace") if isinstance(raw_host, (bytes, bytearray)) else str(raw_host)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, f"http://{host}:{port}", ctx


class TestBlindIsolationAndGuards(_ServerTestBase):
    def test_examples_server_auto_read_only_and_csrf_enforced(self) -> None:
        _, url, ctx = self._start_server(EXAMPLES_DIR)
        self.assertTrue(ctx["read_only"])
        self.assertTrue(ctx["protected_dir"])

        # Index HTML served with boot config and CSP header
        code, hdrs, raw = _http_request(url, "GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("Content-Security-Policy", hdrs)
        html = raw.decode("utf-8")
        self.assertIn(ctx["csrf_token"], html)
        self.assertIn("Ashlar", html)
        self.assertIn("Two ways to work in Ashlar", html)
        self.assertIn("Try Blind Review", html)
        self.assertIn("getBlindOptions", html)
        self.assertIn("computeBlindAgreement", html)

        # Missing CSRF rejected
        code_no_csrf, _, _ = _http_request(
            url, "POST", "/api/assessments/ASM-2026-002/start-review", body={}
        )
        self.assertEqual(code_no_csrf, 403)

        # Valid CSRF still blocked by auto read-only protection on examples/
        code_ro, _, ro_raw = _http_request(
            url,
            "POST",
            "/api/assessments/ASM-2026-002/start-review",
            body={},
            headers={"X-Ashlar-Token": ctx["csrf_token"]},
        )
        self.assertEqual(code_ro, 403)
        self.assertIn("read-only", ro_raw.decode("utf-8"))

        # Stateless ACH preview allowed with valid CSRF even when read-only
        code_prev, _, prev_raw = _http_request(
            url,
            "POST",
            "/api/ach/preview",
            body={"assessment_id": "ASM-2026-002", "overrides": ["E6:H1=I"]},
            headers={"X-Ashlar-Token": ctx["csrf_token"]},
        )
        self.assertEqual(code_prev, 200)
        prev = json.loads(prev_raw.decode("utf-8"))
        self.assertEqual(prev["scores"]["H2"], 0)
        self.assertEqual(prev["scores"]["H1"], 1)
        self.assertEqual(prev["leading_hypothesis_id"], "H2")
        self.assertEqual(prev["sensitivity"]["score_margin"], 1)

    def test_strict_and_light_blind_api_isolation(self) -> None:
        _, url, _ = self._start_server(EXAMPLES_DIR)

        # Default GET (no view param) is transparent ('full') so analysts can read & learn immediately
        code_def, _, raw_def = _http_request(url, "GET", "/api/assessments/ASM-2026-002")
        self.assertEqual(code_def, 200)
        def_payload = json.loads(raw_def.decode("utf-8"))
        self.assertEqual(def_payload["meta"]["view"], "full")
        self.assertIn("statement", def_payload["record"]["claim"])

        code, _, raw = _http_request(url, "GET", "/api/assessments/ASM-2026-002?view=strict-blind")
        self.assertEqual(code, 200)
        payload = json.loads(raw.decode("utf-8"))
        rec = payload["record"]

        # Claim, judgment, routing, skill_chain stripped
        self.assertNotIn("statement", rec["claim"])
        self.assertNotIn("narrative", rec["claim"])
        self.assertIsNone(rec["judgment"]["ai_judgment"])
        self.assertIsNone(rec["judgment"]["effective_judgment"]["estimative_probability"])
        self.assertNotIn("routing_rationale", rec["provenance"])
        self.assertNotIn("skill_chain", rec["provenance"])

        # Decision context paths randomized and leading/alt keys stripped
        dc = rec["decision_context"]
        self.assertNotIn("if_leading_holds", dc)
        self.assertNotIn("if_alternative_holds", dc)
        self.assertEqual(len(dc["blind_paths"]), 2)

        # ACH cell scores, reasoning, leading, sensitivity stripped
        ach = next(a for a in rec["sat_artifacts"] if a["technique"] == "ach")
        self.assertNotIn("leading_hypothesis_id", ach)
        self.assertNotIn("sensitivity", ach)
        for h in ach["hypotheses"]:
            self.assertNotIn("inconsistency_score", h)
        for row in ach["_matrix_rows"]:
            self.assertNotIn("scores", row)
            self.assertNotIn("ai_reasoning", row)

        # Local KAC statements/IDs hidden
        kac = next(a for a in rec["sat_artifacts"] if a["technique"] == "kac")
        self.assertEqual(kac["assumptions"], [])
        self.assertEqual(kac["_strict_hidden_count"], 3)
        self.assertEqual(kac["_strict_fragility_counts"]["high"], 1)

        # Embedded Devil's Advocacy omitted; QoI overall_quality hidden
        self.assertFalse(any(a["technique"] == "devils-advocacy" for a in rec["sat_artifacts"]))
        qoi = next(a for a in rec["sat_artifacts"] if a["technique"] == "quality-of-info")
        self.assertNotIn("overall_quality", qoi)

        # Signpost direction/target hidden
        sp = next(a for a in rec["sat_artifacts"] if a["technique"] == "indicators-signposts")
        for item in sp["signposts"]:
            self.assertNotIn("direction", item)
            self.assertNotIn("target_hypothesis_id", item)

        # Light blind keeps ACH scores & KAC statements while hiding claim/judgment/leading/impact_if_wrong
        code_l, _, raw_l = _http_request(url, "GET", "/api/assessments/ASM-2026-002?view=light-blind")
        self.assertEqual(code_l, 200)
        rec_l = json.loads(raw_l.decode("utf-8"))["record"]
        self.assertNotIn("statement", rec_l["claim"])
        self.assertIsNone(rec_l["judgment"]["ai_judgment"])
        ach_l = next(a for a in rec_l["sat_artifacts"] if a["technique"] == "ach")
        self.assertNotIn("leading_hypothesis_id", ach_l)
        self.assertIn("scores", ach_l["_matrix_rows"][0])
        kac_l = next(a for a in rec_l["sat_artifacts"] if a["technique"] == "kac")
        self.assertEqual(len(kac_l["assumptions"]), 3)
        self.assertNotIn("impact_if_wrong", kac_l["assumptions"][0])

    def test_strict_blind_masks_links_and_cluster_enums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p_ach = work / "ach.json"
            rec_ach = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"))
            rec_ach["links"] = [
                {
                    "relationship": "contradicts",
                    "target_type": "assessment",
                    "target_id": "ASM-2026-001",
                    "note": "Opposes prior assessment.",
                }
            ]
            # Copy referenced workpaper so hydration succeeds
            wp_dir = work / "workpapers"
            wp_dir.mkdir(exist_ok=True)
            shutil.copy2(EXAMPLES_DIR / "workpapers" / "ASM-2026-002.ach.json", wp_dir / "ASM-2026-002.ach.json")
            cti_assess.save_json(p_ach, rec_ach)

            out = ashlar_web.build_ui_assessment_payload(rec_ach, p_ach, view="strict-blind", base_dir=work)
            lk = out["record"]["links"][0]
            self.assertEqual(lk["relationship"], "[linked]")
            self.assertNotIn("note", lk)

            p_gap = EXAMPLES_DIR / "unc6040-unc6240-handoff-gap.json"
            rec_gap = copy.deepcopy(cti_assess.load_record(p_gap))
            rec_gap["collection_gaps"][0]["resolves"].append("handoff-iab-to-affiliate")
            out_gap = ashlar_web.build_ui_assessment_payload(rec_gap, p_gap, view="strict-blind", base_dir=EXAMPLES_DIR)
            self.assertIn("[masked-hypothesis]", out_gap["record"]["collection_gaps"][0]["resolves"])
            self.assertNotIn("handoff-iab-to-affiliate", out_gap["record"]["collection_gaps"][0]["resolves"])

            # Verify full payload exposes unmasked fields & snapshot endpoint verifies SHA-256
            out_full = ashlar_web.build_ui_assessment_payload(
                cti_assess.load_record(EXAMPLES_DIR / "unc6201-grimbolt-attribution.json"),
                EXAMPLES_DIR / "unc6201-grimbolt-attribution.json",
                view="full",
                base_dir=EXAMPLES_DIR,
            )
            self.assertIn("statement", out_full["record"]["claim"])
            self.assertEqual(out_full["meta"]["unique_source_count"], 1)
            bd = out_full["meta"]["source_breakdown"]
            self.assertEqual(bd["groups"], {"GTIG": 8})
            self.assertEqual(bd["baseline_context_count"], 1)


class TestLiveLifecycleMutations(_ServerTestBase):
    def test_workspace_snapshot_review_blast_resolve_supersede_and_stix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copytree(EXAMPLES_DIR, work, dirs_exist_ok=True)
            p002_init = work / "unc6201-grimbolt-attribution.json"
            rec002_init = cti_assess.load_record(p002_init)
            rec002_init.get("provenance", {}).pop("formal_workpaper_ref", None)
            cti_assess.save_json(p002_init, rec002_init)
            _, url, ctx = self._start_server(work)
            self.assertFalse(ctx["read_only"])
            hdr = {"X-Ashlar-Token": ctx["csrf_token"]}

            # Workspace index & graph
            code_ws, _, raw_ws = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(code_ws, 200)
            ws = json.loads(raw_ws.decode("utf-8"))
            self.assertEqual(len(ws["items"]), 8)
            nodes_by_id = {n["id"]: n for n in ws["graph"]["nodes"]}
            self.assertIn("ASM-2026-002#A3", nodes_by_id)
            self.assertIn("grp:GTIG", nodes_by_id)
            asm002_node = nodes_by_id["ASM-2026-002@v1"]
            self.assertTrue(asm002_node["full_title"])
            self.assertGreaterEqual(asm002_node["kac_count"], 1)
            self.assertIn("high_risk_kac_count", asm002_node)
            self.assertTrue(isinstance(asm002_node["evidence_refs"], list) and len(asm002_node["evidence_refs"]) > 0)
            a3_node = nodes_by_id["ASM-2026-002#A3"]
            self.assertTrue(a3_node["statement"])
            self.assertTrue(a3_node["is_shared"])
            self.assertGreaterEqual(a3_node["referenced_by_count"], 1)
            gtig_node = nodes_by_id["grp:GTIG"]
            self.assertTrue(gtig_node["is_shared"])
            self.assertGreaterEqual(gtig_node["assessment_count"], 2)
            item002 = next(i for i in ws["items"] if i["assessment_id"] == "ASM-2026-002")
            self.assertIn("UNC6201", item002.get("question", ""))

            # L2 snapshot verified SHA-256
            code_snap, _, raw_snap = _http_request(url, "GET", "/api/assessments/ASM-2026-002/snapshot/E1")
            self.assertEqual(code_snap, 200)
            snap = json.loads(raw_snap.decode("utf-8"))
            self.assertTrue(snap["verified"])
            self.assertIsNotNone(snap["content"])

            # Start review -> in-review
            code_sr, _, raw_sr = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-002/start-review",
                body={"reviewer": "analyst:tester"},
                headers=hdr,
            )
            self.assertEqual(code_sr, 200)
            sr = json.loads(raw_sr.decode("utf-8"))
            self.assertEqual(sr["summary"]["status"], "in-review")
            self.assertTrue(sr["summary"]["saved"])

            # Optimistic lock conflict -> 409
            code_409, _, _ = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-002/review",
                body={
                    "decision": "defer",
                    "reviewer": "analyst:tester",
                    "rationale": "Stale lock test",
                    "if_updated_at": "1999-01-01T00:00:00Z",
                },
                headers=hdr,
            )
            self.assertEqual(code_409, 409)

            # Amend with ACH cell override & KAC override breaking the 0-0 tie
            code_rev, _, raw_rev = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-002/review",
                body={
                    "decision": "amend",
                    "reviewer": "analyst:tester",
                    "rationale": "Breaking tie after reviewing E6/E8 cluster caveats.",
                    "verified_evidence_refs": ["E1", "E6", "E8"],
                    "reviewed_assumption_ids": ["A1", "A3"],
                    "alternative_considered": "Direct UNC5221 tooling evolution remains plausible without C2 links.",
                    "unanchored": True,
                    "blind_mode": "strict",
                    "cell_overrides": ["E6:H1=I"],
                    "assumption_overrides": ["A1=challenged"],
                },
                headers=hdr,
            )
            self.assertEqual(code_rev, 200, raw_rev.decode("utf-8"))
            rev = json.loads(raw_rev.decode("utf-8"))
            self.assertEqual(rev["summary"]["status"], "amended")
            self.assertTrue(rev["summary"]["saved"])

            p002 = work / "unc6201-grimbolt-attribution.json"
            rec002 = cti_assess.load_record(p002)
            errs002, _ = cti_assess.validate_record(rec002, p002)
            self.assertEqual(errs002, [])
            ach002 = next(a for a in rec002["sat_artifacts"] if a["technique"] == "ach")
            self.assertEqual(ach002["leading_hypothesis_id"], "H2")

            # Endorse ASM-2026-003, then flag via blast-radius on ASM-2026-002#A3
            code_e3, _, raw_e3 = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-003/review",
                body={
                    "decision": "endorse",
                    "reviewer": "analyst:tester",
                    "rationale": "Confirmed EDR blind-spot rationale.",
                    "verified_evidence_refs": ["E2", "E4"],
                    "reviewed_assumption_ids": ["A1"],
                    "alternative_considered": "Narrow binary signatures might suffice if host EDR existed.",
                    "unanchored": True,
                    "blind_mode": "strict",
                },
                headers=hdr,
            )
            self.assertEqual(code_e3, 200, raw_e3.decode("utf-8"))

            code_br, _, raw_br = _http_request(
                url,
                "POST",
                "/api/blast-radius/flag",
                body={"target": "ASM-2026-002#A3", "reviewer": "analyst:tester"},
                headers=hdr,
            )
            self.assertEqual(code_br, 200)
            br = json.loads(raw_br.decode("utf-8"))
            self.assertIn("ASM-2026-003", br["flagged_needs_review"])
            self.assertEqual(
                cti_assess.load_record(work / "virtualization-hunt-prioritization.json")["status"],
                "needs-review",
            )

            # Endorse lightweight ASM-2026-006, resolve confirmed, supersede to v2
            code_e6, _, raw_e6 = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/review",
                body={
                    "decision": "endorse",
                    "reviewer": "analyst:tester",
                    "rationale": "Routine ClickFix triage confirmed.",
                    "verified_evidence_refs": ["E1"],
                    "unanchored": True,
                    "blind_mode": "light",
                },
                headers=hdr,
            )
            self.assertEqual(code_e6, 200, raw_e6.decode("utf-8"))

            code_res, _, raw_res = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/resolve",
                body={"outcome": "confirmed", "note": "No novel evasion observed.", "resolved_by": "analyst:tester"},
                headers=hdr,
            )
            self.assertEqual(code_res, 200, raw_res.decode("utf-8"))

            code_sup, _, raw_sup = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/supersede",
                body={"reviewer": "analyst:tester", "rationale": "Refreshing triage for Q4 lures."},
                headers=hdr,
            )
            self.assertEqual(code_sup, 200, raw_sup.decode("utf-8"))
            sup = json.loads(raw_sup.decode("utf-8"))
            self.assertEqual(sup["summary"]["new_version"], 2)
            self.assertTrue(Path(sup["summary"]["new_path"]).is_file())

            # STIX 2.1 bundle download
            code_stix, stix_hdrs, raw_stix = _http_request(url, "GET", "/api/assessments/ASM-2026-002/stix")
            self.assertEqual(code_stix, 200)
            self.assertIn("attachment", stix_hdrs.get("Content-Disposition", ""))
            stix_bundle = json.loads(raw_stix.decode("utf-8"))
            self.assertEqual(stix_bundle["type"], "bundle")

            # Read-only flag check on non-protected dir
            _, ro_url, ro_ctx = self._start_server(work, read_only=True)
            code_ro, _, _ = _http_request(
                ro_url,
                "POST",
                "/api/assessments/ASM-2026-006/start-review",
                body={},
                headers={"X-Ashlar-Token": ro_ctx["csrf_token"]},
            )
            self.assertEqual(code_ro, 403)


class TestExportHtml(unittest.TestCase):
    def test_export_html_default_and_with_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_no_snap = Path(td) / "no-snap.html"
            out_with_snap = Path(td) / "with-snap.html"

            _, stats_no = ashlar_web.export_workspace_html(EXAMPLES_DIR, out_no_snap, include_snapshots=False)
            self.assertEqual(stats_no["count"], 8)
            self.assertEqual(stats_no["snapshot_count"], 0)
            html_no = out_no_snap.read_text(encoding="utf-8")
            m = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_no, re.S)
            self.assertIsNotNone(m)
            assert m is not None
            bundle_no = json.loads(m.group(1))
            self.assertNotIn("snapshots", bundle_no["records"]["ASM-2026-002@v1"])

            _, stats_yes = ashlar_web.export_workspace_html(EXAMPLES_DIR, out_with_snap, include_snapshots=True)
            self.assertGreater(stats_yes["snapshot_count"], 0)
            html_yes = out_with_snap.read_text(encoding="utf-8")
            m2 = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_yes, re.S)
            self.assertIsNotNone(m2)
            assert m2 is not None
            bundle_yes = json.loads(m2.group(1))
            self.assertIn("E1", bundle_yes["records"]["ASM-2026-002@v1"]["snapshots"])

    def test_export_html_escapes_script_breakout_and_cli_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p = work / "xss.json"
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            evil = "</script><img src=x onerror=alert(1)>"
            rec["evidence"][0]["summary"] = f"Adversarial sample: {evil}"
            cti_assess.save_json(p, rec)

            out_html = work / "xss.html"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cti_assess.main(["export-html", str(p), "--output", str(out_html)])
            self.assertEqual(rc, 0)
            html = out_html.read_text(encoding="utf-8")
            m = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html, re.S)
            self.assertIsNotNone(m)
            assert m is not None
            raw_json_slice = m.group(1)
            self.assertNotIn("</script>", raw_json_slice.lower())
            parsed = json.loads(raw_json_slice)
            self.assertIn(evil, parsed["records"]["ASM-2026-006@v1"]["views"]["full"]["record"]["evidence"][0]["summary"])

            # serve --help parses cleanly
            help_buf = io.StringIO()
            with contextlib.redirect_stdout(help_buf):
                with self.assertRaises(SystemExit) as cm:
                    cti_assess.main(["serve", "--help"])
            self.assertEqual(cm.exception.code, 0)
            self.assertIn("--allow-writes", help_buf.getvalue())


class TestModelProvenanceWorkbench(_ServerTestBase):
    def test_strict_blind_hides_model_provenance_and_other_views_show_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p = work / "prov.json"
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            rec["provenance"]["model"] = "anthropic/claude-opus-4-6"
            rec["provenance"]["reasoning_effort"] = "high"
            rec["provenance"]["model_source"] = "runtime"
            rec["provenance"]["execution_mode"] = "isolated-subagents"
            cti_assess.save_json(p, rec)

            _, url, _ = self._start_server(work)

            # strict-blind strips all 4 from JSON record and rendered markdown
            c_s, _, raw_s = _http_request(url, "GET", "/api/assessments/ASM-2026-006?view=strict-blind")
            self.assertEqual(c_s, 200)
            ps = json.loads(raw_s.decode("utf-8"))
            for field in ("model", "reasoning_effort", "model_source", "execution_mode"):
                self.assertNotIn(field, ps["record"]["provenance"])
            for token in ("anthropic/claude-opus-4-6", "reasoning_effort=", "model_source=", "execution_mode="):
                self.assertNotIn(token, ps["markdown"])

            # light-blind, full, and consumer preserve all 4
            for vname in ("light-blind", "full", "consumer"):
                c_v, _, raw_v = _http_request(url, "GET", f"/api/assessments/ASM-2026-006?view={vname}")
                self.assertEqual(c_v, 200)
                pv = json.loads(raw_v.decode("utf-8"))
                self.assertEqual(pv["record"]["provenance"]["model"], "anthropic/claude-opus-4-6")
                self.assertEqual(pv["record"]["provenance"]["reasoning_effort"], "high")
                self.assertEqual(pv["record"]["provenance"]["model_source"], "runtime")
                self.assertEqual(pv["record"]["provenance"]["execution_mode"], "isolated-subagents")
                for token in ("anthropic/claude-opus-4-6", "reasoning_effort=", "model_source=", "execution_mode="):
                    self.assertIn(token, pv["markdown"])

    def test_stamp_provenance_and_supersede_options_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copy2(EXAMPLES_DIR / "clickfix-lure-triage.json", work / "clickfix-lure-triage.json")
            snap_dir = work / "snapshots"
            snap_dir.mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", snap_dir / "ASM-2026-006-E1.json")

            _, url, ctx = self._start_server(work)
            hdr = {"X-Ashlar-Token": ctx["csrf_token"]}

            # Missing CSRF -> 403
            c_nocsrf, _, _ = _http_request(
                url, "POST", "/api/assessments/ASM-2026-006/stamp-provenance", body={"model": "x/y"}
            )
            self.assertEqual(c_nocsrf, 403)

            # Read-only server -> 403
            _, ro_url, ro_ctx = self._start_server(work, read_only=True)
            c_ro, _, _ = _http_request(
                ro_url,
                "POST",
                "/api/assessments/ASM-2026-006/stamp-provenance",
                body={"model": "x/y"},
                headers={"X-Ashlar-Token": ro_ctx["csrf_token"]},
            )
            self.assertEqual(c_ro, 403)

            # Optimistic lock mismatch -> 409
            c_409, _, _ = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/stamp-provenance",
                body={"model": "google/gemini-2.5-pro", "if_updated_at": "1999-01-01T00:00:00Z"},
                headers=hdr,
            )
            self.assertEqual(c_409, 409)

            # Valid stamp normalizes xhigh -> max, infers user-declared, refreshes index.jsonl
            c_ok, _, raw_ok = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/stamp-provenance",
                body={
                    "model": "google/gemini-2.5-pro",
                    "reasoning_effort": "xhigh",
                    "execution_mode": "single-context",
                },
                headers=hdr,
            )
            self.assertEqual(c_ok, 200, raw_ok.decode("utf-8"))
            res_ok = json.loads(raw_ok.decode("utf-8"))
            self.assertTrue(res_ok["summary"]["saved"])
            self.assertEqual(res_ok["summary"]["provenance"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(res_ok["summary"]["provenance"]["reasoning_effort"], "max")
            self.assertEqual(res_ok["summary"]["provenance"]["model_source"], "user-declared")
            self.assertEqual(res_ok["summary"]["provenance"]["execution_mode"], "single-context")
            self.assertTrue(any("xhigh" in w and "max" in w for w in res_ok["warnings"]), res_ok["warnings"])

            # GET /api/workspace L0 entry includes stamped model fields
            c_ws, _, raw_ws = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(c_ws, 200)
            ws_item = next(i for i in json.loads(raw_ws.decode("utf-8"))["items"] if i["assessment_id"] == "ASM-2026-006")
            self.assertEqual(ws_item["model"], "google/gemini-2.5-pro")
            self.assertEqual(ws_item["reasoning_effort"], "max")
            self.assertEqual(ws_item["model_source"], "user-declared")
            self.assertEqual(ws_item["execution_mode"], "single-context")

            # clear_model resets model, reasoning_effort, model_source to None
            c_clr, _, raw_clr = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/stamp-provenance",
                body={"clear_model": True},
                headers=hdr,
            )
            self.assertEqual(c_clr, 200, raw_clr.decode("utf-8"))
            clr_prov = json.loads(raw_clr.decode("utf-8"))["summary"]["provenance"]
            self.assertIsNone(clr_prov["model"])
            self.assertIsNone(clr_prov["reasoning_effort"])
            self.assertIsNone(clr_prov["model_source"])

            # Re-stamp before testing supersede options across 3 copies
            def _make_sup_dir(sub: str) -> tuple[Path, str, dict[str, str]]:
                sd = work / sub
                sd.mkdir()
                rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
                rec["provenance"]["model"] = "anthropic/claude-opus-4-6"
                rec["provenance"]["reasoning_effort"] = "high"
                rec["provenance"]["model_source"] = "runtime"
                rec["provenance"]["execution_mode"] = "isolated-subagents"
                cti_assess.save_json(sd / "clickfix-lure-triage.json", rec)
                (sd / "snapshots").mkdir()
                shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", sd / "snapshots" / "ASM-2026-006-E1.json")
                _, su, sc = self._start_server(sd)
                return sd, su, {"X-Ashlar-Token": sc["csrf_token"]}

            # 1) Default supersede clears model provenance on v2
            _, su1, sh1 = _make_sup_dir("sup_clear")
            c1, _, r1 = _http_request(
                su1, "POST", "/api/assessments/ASM-2026-006/supersede",
                body={"reviewer": "analyst:t", "rationale": "Default supersede clears provenance."},
                headers=sh1,
            )
            self.assertEqual(c1, 200, r1.decode("utf-8"))
            v2_1 = cti_assess.load_record(Path(json.loads(r1.decode("utf-8"))["summary"]["new_path"]))
            for k in ("model", "reasoning_effort", "model_source", "execution_mode"):
                self.assertIsNone(v2_1["provenance"][k])

            # 2) keep_model_provenance=True preserves all 4 fields
            _, su2, sh2 = _make_sup_dir("sup_keep")
            c2, _, r2 = _http_request(
                su2, "POST", "/api/assessments/ASM-2026-006/supersede",
                body={"reviewer": "analyst:t", "rationale": "Keep provenance.", "keep_model_provenance": True},
                headers=sh2,
            )
            self.assertEqual(c2, 200, r2.decode("utf-8"))
            v2_2 = cti_assess.load_record(Path(json.loads(r2.decode("utf-8"))["summary"]["new_path"]))
            self.assertEqual(v2_2["provenance"]["model"], "anthropic/claude-opus-4-6")
            self.assertEqual(v2_2["provenance"]["reasoning_effort"], "high")
            self.assertEqual(v2_2["provenance"]["model_source"], "runtime")
            self.assertEqual(v2_2["provenance"]["execution_mode"], "isolated-subagents")

            # 3) Explicit model/reasoning_effort overrides set them on v2
            _, su3, sh3 = _make_sup_dir("sup_ovr")
            c3, _, r3 = _http_request(
                su3, "POST", "/api/assessments/ASM-2026-006/supersede",
                body={
                    "reviewer": "analyst:t",
                    "rationale": "Override provenance.",
                    "model": "google/gemini-2.5-pro",
                    "reasoning_effort": "medium",
                },
                headers=sh3,
            )
            self.assertEqual(c3, 200, r3.decode("utf-8"))
            v2_3 = cti_assess.load_record(Path(json.loads(r3.decode("utf-8"))["summary"]["new_path"]))
            self.assertEqual(v2_3["provenance"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(v2_3["provenance"]["reasoning_effort"], "medium")
            self.assertEqual(v2_3["provenance"]["model_source"], "user-declared")

    def test_html_workbench_hooks_and_static_export_model_calibration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p = work / "clickfix-lure-triage.json"
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            rec["provenance"]["model"] = "anthropic/claude-opus-4-6"
            rec["provenance"]["reasoning_effort"] = "high"
            rec["provenance"]["model_source"] = "runtime"
            rec["provenance"]["execution_mode"] = "isolated-subagents"
            rec["status"] = "endorsed"
            rec["judgment"]["effective_judgment"]["set_by"] = "human-endorsed"
            rec["reviews"] = [
                {
                    "review_id": "REV-001",
                    "reviewer": "analyst:tester",
                    "reviewed_at": "2026-01-01T00:00:00Z",
                    "decision": "endorse",
                    "rationale": "Confirmed triage.",
                    "verification": {
                        "verified_evidence_refs": ["E1"],
                        "reviewed_assumption_ids": [],
                        "unanchored_review": True,
                        "blind_mode": "light",
                    },
                }
            ]
            rec["judgment"]["calibration"] = {
                "outcome": "confirmed",
                "resolved_at": "2026-01-02T00:00:00Z",
                "resolved_by": "analyst:tester",
                "resolution_note": "Observed in the wild.",
            }
            cti_assess.save_json(p, rec)
            (work / "snapshots").mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", work / "snapshots" / "ASM-2026-006-E1.json")

            _, url, _ = self._start_server(work)
            code, _, raw = _http_request(url, "GET", "/")
            self.assertEqual(code, 200)
            html = raw.decode("utf-8")
            for needle in (
                "tabModels", "viewModels", "renderModelsView", "drawer-provenance",
                "fModel", "fEffort", "stamp-provenance",
                "modelSuggestions", "isPlaceholderModel", "submitBatchProvenance",
                "Unset (null)", "google/gemini-2.5-pro",
            ):
                self.assertIn(needle, html)

            out_html = work / "bundle.html"
            ashlar_web.export_workspace_html(work, out_html)
            exported = out_html.read_text(encoding="utf-8")
            m = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', exported, re.S)
            self.assertIsNotNone(m)
            assert m is not None
            bundle = json.loads(m.group(1))
            ws_item = bundle["workspace"]["items"][0]
            self.assertEqual(ws_item["model"], "anthropic/claude-opus-4-6")
            self.assertEqual(ws_item["reasoning_effort"], "high")
            self.assertEqual(ws_item["execution_mode"], "isolated-subagents")
            cal = bundle["workspace"]["calibration"]
            self.assertIn("anthropic/claude-opus-4-6@high", cal["by_model"])
            self.assertIn("anthropic/claude-opus-4-6@high", cal["process_audit"]["by_model"])

    def test_batch_provenance_endpoint_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "snapshots").mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", work / "snapshots" / "ASM-2026-006-E1.json")

            def _mk(name: str, aid: str, model_val: str | None = None, status: str = "ai-candidate") -> Path:
                r = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
                r["assessment_id"] = aid
                r["status"] = status
                r["provenance"]["model"] = model_val
                p = work / name
                cti_assess.save_json(p, r)
                return p

            _mk("m1.json", "ASM-BAT-1", None)
            _mk("m2.json", "ASM-BAT-2", "subagent")
            _mk("m3.json", "ASM-BAT-3", None, status="superseded")

            _, url, ctx = self._start_server(work)
            hdr = {"X-Ashlar-Token": ctx["csrf_token"]}

            # CSRF guard
            c_nc, _, _ = _http_request(url, "POST", "/api/provenance/batch", body={"targets": [{"assessment_id": "ASM-BAT-1"}], "model": "x"})
            self.assertEqual(c_nc, 403)

            # Read-only guard
            _, ro_url, ro_ctx = self._start_server(work, read_only=True)
            c_ro, _, _ = _http_request(
                ro_url, "POST", "/api/provenance/batch",
                body={"targets": [{"assessment_id": "ASM-BAT-1"}], "model": "x"},
                headers={"X-Ashlar-Token": ro_ctx["csrf_token"]},
            )
            self.assertEqual(c_ro, 403)

            # Validation guards (400)
            c_empty, _, _ = _http_request(url, "POST", "/api/provenance/batch", body={"targets": [], "model": "x"}, headers=hdr)
            self.assertEqual(c_empty, 400)
            c_nofield, _, _ = _http_request(url, "POST", "/api/provenance/batch", body={"targets": [{"assessment_id": "ASM-BAT-1"}]}, headers=hdr)
            self.assertEqual(c_nofield, 400)

            # Valid batch stamp: updates m1 & m2, skips terminal m3
            c_ok, _, raw_ok = _http_request(
                url, "POST", "/api/provenance/batch",
                body={
                    "targets": [
                        {"assessment_id": "ASM-BAT-1", "version": 1},
                        {"assessment_id": "ASM-BAT-2", "version": 1},
                        {"assessment_id": "ASM-BAT-3", "version": 1},
                    ],
                    "model": "google/gemini-2.5-pro",
                    "reasoning_effort": "high",
                    "execution_mode": "isolated-subagents",
                },
                headers=hdr,
            )
            self.assertEqual(c_ok, 200, raw_ok.decode("utf-8"))
            d_ok = json.loads(raw_ok.decode("utf-8"))
            self.assertEqual({u["assessment_id"] for u in d_ok["updated"]}, {"ASM-BAT-1", "ASM-BAT-2"})
            self.assertEqual({s["assessment_id"] for s in d_ok["skipped"]}, {"ASM-BAT-3"})
            self.assertEqual(d_ok["failed"], [])

            # Workspace L0 refreshed with model_source
            c_ws, _, raw_ws = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(c_ws, 200)
            ws_by_id = {i["assessment_id"]: i for i in json.loads(raw_ws.decode("utf-8"))["items"]}
            self.assertEqual(ws_by_id["ASM-BAT-1"]["model"], "google/gemini-2.5-pro")
            self.assertEqual(ws_by_id["ASM-BAT-1"]["model_source"], "user-declared")
            self.assertEqual(ws_by_id["ASM-BAT-2"]["model"], "google/gemini-2.5-pro")
            self.assertIsNone(ws_by_id["ASM-BAT-3"].get("model"))

            # Batch clear_model resets m1 & m2
            c_clr, _, raw_clr = _http_request(
                url, "POST", "/api/provenance/batch",
                body={"targets": [{"assessment_id": "ASM-BAT-1"}, {"assessment_id": "ASM-BAT-2"}], "clear_model": True},
                headers=hdr,
            )
            self.assertEqual(c_clr, 200, raw_clr.decode("utf-8"))
            d_clr = json.loads(raw_clr.decode("utf-8"))
            self.assertEqual({u["assessment_id"] for u in d_clr["updated"]}, {"ASM-BAT-1", "ASM-BAT-2"})
            self.assertIsNone(d_clr["updated"][0]["provenance"]["model"])


class TestSecurityHardeningAndCsp(_ServerTestBase):
    def test_live_nonce_csp_headers_and_zero_inline_handlers(self) -> None:
        _, url, _ = self._start_server(EXAMPLES_DIR)
        code, hdrs, raw = _http_request(url, "GET", "/")
        self.assertEqual(code, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("script-src 'nonce-", csp)
        self.assertNotIn("script-src 'unsafe-inline'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

        html = raw.decode("utf-8")
        # Zero inline HTML event handler attributes (only JS property assignments like cpBtn.onclick = ...)
        inline_attr_hits = re.findall(r"<[^>]*\s+on(?:click|change|input|toggle|keydown)\s*=", html, re.I)
        self.assertEqual(inline_attr_hits, [], f"Unexpected inline event handlers: {inline_attr_hits}")

    def test_host_origin_sec_fetch_and_non_loopback_guards(self) -> None:
        _, url, ctx = self._start_server(EXAMPLES_DIR)
        # Untrusted Host (DNS rebinding) -> 421
        c_host, _, _ = _http_request(url, "GET", "/api/workspace", headers={"Host": "attacker.example:8765"})
        self.assertEqual(c_host, 421)

        # Cross-origin Origin -> 403
        c_org, _, _ = _http_request(url, "GET", "/api/workspace", headers={"Origin": "https://evil.example"})
        self.assertEqual(c_org, 403)

        # Cross-site Sec-Fetch-Site -> 403
        c_sfs, _, _ = _http_request(url, "GET", "/api/workspace", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(c_sfs, 403)

        # Non-loopback host refused without explicit override
        with self.assertRaises(ValueError):
            ashlar_web.create_server(EXAMPLES_DIR, host="0.0.0.0", port=0)

        # Chunked POST rejected
        host_port = url.split("://", 1)[1]
        host, port_s = host_port.rsplit(":", 1)
        conn = http.client.HTTPConnection(host, int(port_s), timeout=10)
        try:
            conn.request(
                "POST",
                "/api/ach/preview",
                body=b"0\r\n\r\n",
                headers={"X-Ashlar-Token": ctx["csrf_token"], "Transfer-Encoding": "chunked"},
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 400)
        finally:
            conn.close()

    def test_stix_content_disposition_ach_bounds_bool_version_and_reserved_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copy2(EXAMPLES_DIR / "clickfix-lure-triage.json", work / "clickfix-lure-triage.json")
            (work / "snapshots").mkdir()
            shutil.copy2(EXAMPLES_DIR / "snapshots" / "ASM-2026-006-E1.json", work / "snapshots" / "ASM-2026-006-E1.json")

            # Hostile assessment_id should be sanitized in Content-Disposition
            evil_rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            evil_id = 'ASM-EVIL";foo=bar'
            evil_rec["assessment_id"] = evil_id
            cti_assess.save_json(work / "evil.json", evil_rec)

            _, url, ctx = self._start_server(work)
            hdr = {"X-Ashlar-Token": ctx["csrf_token"]}
            enc = "ASM-EVIL%22%3Bfoo%3Dbar"
            c_stix, s_hdrs, _ = _http_request(url, "GET", f"/api/assessments/{enc}/stix")
            self.assertEqual(c_stix, 200)
            cd = s_hdrs.get("Content-Disposition", "")
            self.assertNotIn("foo=bar", cd)
            self.assertIn('filename="ASM-EVIL_foo_bar-v1.stix.json"', cd)

            # ACH preview bounds enforced
            c_big, _, _ = _http_request(
                url,
                "POST",
                "/api/ach/preview",
                body={"hypotheses": [{"id": f"H{i}", "label": "x"} for i in range(15)], "rows": []},
                headers=hdr,
            )
            self.assertEqual(c_big, 400)

            c_bad, _, _ = _http_request(
                url,
                "POST",
                "/api/ach/preview",
                body={"hypotheses": ["not-a-dict"], "rows": []},
                headers=hdr,
            )
            self.assertEqual(c_bad, 400)

            # Boolean version rejected
            c_bool, _, _ = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/start-review",
                body={"version": True},
                headers=hdr,
            )
            self.assertEqual(c_bool, 400)

            # Windows reserved filename rejected on supersede
            c_win, _, _ = _http_request(
                url,
                "POST",
                "/api/assessments/ASM-2026-006/supersede",
                body={"reviewer": "analyst:t", "rationale": "Test reserved name.", "out_filename": "CON.json"},
                headers=hdr,
            )
            self.assertEqual(c_win, 400)

            # _safe_json_for_script escapes U+2028 and U+2029
            escaped = ashlar_web._safe_json_for_script({"s": "a\u2028b\u2029c"})
            self.assertNotIn("\u2028", escaped)
            self.assertNotIn("\u2029", escaped)
            self.assertIn("\\u2028", escaped)
            self.assertIn("\\u2029", escaped)

    def test_snapshot_hash_mismatch_fails_closed_and_excluded_from_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            snap_dir = work / "snapshots"
            snap_dir.mkdir()
            snap_file = snap_dir / "ASM-2026-006-E1.json"
            snap_file.write_text('{"tampered": true}\n', encoding="utf-8")
            cti_assess.save_json(work / "clickfix-lure-triage.json", rec)

            _, url, _ = self._start_server(work)
            c_fail, _, raw_fail = _http_request(url, "GET", "/api/assessments/ASM-2026-006/snapshot/E1")
            self.assertEqual(c_fail, 409)
            snap_fail = json.loads(raw_fail.decode("utf-8"))
            self.assertFalse(snap_fail["verified"])
            self.assertTrue(snap_fail["requires_override"])
            self.assertIsNone(snap_fail["content"])
            self.assertTrue(snap_fail["untrusted_notice"])

            # Explicit allow_unverified=true returns content
            c_ovr, _, raw_ovr = _http_request(
                url, "GET", "/api/assessments/ASM-2026-006/snapshot/E1?allow_unverified=true"
            )
            self.assertEqual(c_ovr, 200)
            self.assertIn("tampered", json.loads(raw_ovr.decode("utf-8"))["content"])

            # Export skips tampered snapshot and reports skipped_snapshots
            out_html = work / "out.html"
            _, stats = ashlar_web.export_workspace_html(work, out_html, include_snapshots=True)
            self.assertEqual(stats["snapshot_count"], 0)
            self.assertEqual(stats["skipped_snapshots"], 1)

    def test_duplicate_port_bind_rejected(self) -> None:
        srv, _, _ = self._start_server(EXAMPLES_DIR)
        host, port = srv.server_address[:2]
        with self.assertRaises(OSError):
            ashlar_web.create_server(EXAMPLES_DIR, host=host, port=port)


class TestBlindParityAndScopedExports(_ServerTestBase):
    def test_blind_strips_claim_title_and_emits_path_map_only_in_full(self) -> None:
        p = EXAMPLES_DIR / "clickfix-lure-triage.json"
        rec = cti_assess.load_record(p)
        self.assertIn("title", rec["claim"])

        out_strict = ashlar_web.build_ui_assessment_payload(rec, p, view="strict-blind", base_dir=EXAMPLES_DIR)
        out_light = ashlar_web.build_ui_assessment_payload(rec, p, view="light-blind", base_dir=EXAMPLES_DIR)
        out_full = ashlar_web.build_ui_assessment_payload(rec, p, view="full", base_dir=EXAMPLES_DIR)

        self.assertNotIn("title", out_strict["record"]["claim"])
        self.assertNotIn("title", out_light["record"]["claim"])
        self.assertIsNone(out_strict["meta"]["blind_path_map"])
        self.assertIsNone(out_light["meta"]["blind_path_map"])
        self.assertIsNotNone(out_full["meta"]["blind_path_map"])
        self.assertIn(out_full["meta"]["blind_path_map"]["leading_index"], (0, 1))

    def test_export_meta_csp_tlp_banner_and_scoped_views(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            rec["evidence"][0]["tlp"] = "TLP:AMBER"
            cti_assess.save_json(work / "active.json", rec)

            rec_old = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "promptlock-circularity-audit.json"))
            rec_old["evidence"][0]["tlp"] = "TLP:RED"
            rec_old["status"] = "superseded"
            cti_assess.save_json(work / "old.json", rec_old)

            # active_only should exclude TLP:RED from superseded record
            html_act, stats_act = ashlar_web.export_workspace_html(work, active_only=True)
            self.assertIn("TLP:AMBER", stats_act["tlp_warning"])
            self.assertNotIn("TLP:RED", stats_act["tlp_warning"])
            self.assertIn('<meta http-equiv="Content-Security-Policy"', html_act)
            self.assertIn("connect-src 'none'", html_act)
            m_boot = re.search(r"window\.__ASHLAR_BOOT__\s*=\s*(\{.*?\});", html_act, re.S)
            self.assertIsNotNone(m_boot)
            assert m_boot is not None
            boot = json.loads(m_boot.group(1))
            self.assertIn("TLP:AMBER", boot["tlp_warning"])

            # --consumer-only bundles only consumer view
            html_con, stats_con = ashlar_web.export_workspace_html(work, active_only=True, views=("consumer",))
            self.assertEqual(stats_con["views"], ["consumer"])
            m_con = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_con, re.S)
            assert m_con is not None
            b_con = json.loads(m_con.group(1))
            self.assertEqual(list(b_con["records"]["ASM-2026-006@v1"]["views"].keys()), ["consumer"])

            # --blind-only bundles only blind views and scrubs unmasked L0/graph/calibration
            html_bl, stats_bl = ashlar_web.export_workspace_html(work, active_only=True, views=("strict-blind", "light-blind"))
            self.assertEqual(set(stats_bl["views"]), {"strict-blind", "light-blind"})
            m_bl = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_bl, re.S)
            assert m_bl is not None
            b_bl = json.loads(m_bl.group(1))
            self.assertNotIn("full", b_bl["records"]["ASM-2026-006@v1"]["views"])
            self.assertNotIn("claim_statement", b_bl["workspace"]["items"][0])
            self.assertEqual(b_bl["workspace"]["graph"]["nodes"], [])
            self.assertEqual(b_bl["workspace"]["calibration"], {})

    def test_workspace_returns_calibration_active(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copytree(EXAMPLES_DIR, work, dirs_exist_ok=True)
            rec = copy.deepcopy(cti_assess.load_record(work / "clickfix-lure-triage.json"))
            rec["status"] = "rejected"
            rec["provenance"]["model"] = "test/rej-model"
            rec["reviews"] = [
                {
                    "review_id": "REV-001",
                    "reviewer": "analyst:tester",
                    "reviewed_at": "2026-01-01T00:00:00Z",
                    "decision": "reject",
                    "rationale": "Rejected for active-only scope test.",
                }
            ]
            cti_assess.save_json(work / "clickfix-lure-triage.json", rec)

            _, url, _ = self._start_server(work)
            code, _, raw = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(code, 200)
            ws = json.loads(raw.decode("utf-8"))
            self.assertEqual(ws["calibration"]["process_audit"]["decisions"]["rejected"], 1)
            self.assertEqual(ws["calibration_active"]["process_audit"]["decisions"]["rejected"], 0)

    def test_blast_radius_supports_source_group_hubs(self) -> None:
        _, url, _ = self._start_server(EXAMPLES_DIR)
        code, _, raw = _http_request(url, "GET", "/api/blast-radius?target=grp:GTIG")
        self.assertEqual(code, 200)
        res = json.loads(raw.decode("utf-8"))
        self.assertEqual(res["impacted_ids"], ["ASM-2026-002", "ASM-2026-003", "ASM-2026-004", "ASM-2026-007"])
        self.assertEqual(res["impacted_count"], 4)
        self.assertTrue(any("-> grp:GTIG" in r for r in res["direct"]["ASM-2026-002"]))

    def test_workspace_exposes_and_renders_requirement_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            rec = copy.deepcopy(cti_assess.load_record(EXAMPLES_DIR / "clickfix-lure-triage.json"))
            rec["decision_context"]["requirement_ids"] = ["PIR-01", "PIR-03"]
            cti_assess.save_json(work / "clickfix-lure-triage.json", rec)

            _, url, _ = self._start_server(work)
            code, _, raw = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(code, 200)
            ws = json.loads(raw.decode("utf-8"))
            self.assertEqual(ws["items"][0]["requirement_ids"], ["PIR-01", "PIR-03"])

            html = ashlar_web._render_spa_html(
                {"mode": "static", "read_only": True, "allowed_views": ["full"], "default_view": "full", "csrf_token": ""}
            )
            self.assertIn("i.requirement_ids", html)
            self.assertIn("PIRs:", html)


class TestClientJsContracts(unittest.TestCase):
    def test_extracted_js_syntax_and_core_helpers(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js not installed")

        html = ashlar_web._render_spa_html(
            {"mode": "static", "read_only": True, "allowed_views": ["full"], "default_view": "full", "csrf_token": ""}
        )
        scripts = [
            m.group(2)
            for m in re.finditer(r"<script([^>]*)>(.*?)</script>", html, re.S)
            if "application/json" not in m.group(1)
        ]
        self.assertGreaterEqual(len(scripts), 2)
        main_js = scripts[-1]

        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
            tf.write(main_js)
            js_path = Path(tf.name)
        try:
            chk = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        finally:
            js_path.unlink(missing_ok=True)

        # Unit-test quoteArg, parseTargetToken, localBlast, and computeBlindAgreement inside Node
        harness = r"""
const assert = require('assert');
function trunc(v, m) { const s = String(v ?? ''); return s.length > m ? s.slice(0, m - 1) + '…' : s; }
function plainPhia(id) { return id || 'Not assigned'; }
"""
        for fname in ("quoteArg", "parseTargetToken", "localBlast", "favorsAlternativePath", "resolveDecisionActions", "computeBlindAgreement", "shouldShowEvidenceChecks", "shouldShowKacChecks"):
            m_fn = re.search(rf"(function {fname}\([\s\S]*?\n  \}})", main_js)
            self.assertIsNotNone(m_fn, f"Could not extract {fname}")
            assert m_fn is not None
            harness += "\n" + m_fn.group(1) + "\n"

        harness += r"""
// 1) Shell quoting preserves $, `, quotes, newlines safely
assert.strictEqual(quoteArg("it's $HOME `id`\nnext", "posix"), "'it'\\''s $HOME `id` next'");
assert.strictEqual(quoteArg("it's $env:X\nnext", "powershell"), "'it''s $env:X next'");

// 2) localBlast handles unversioned assessment IDs, transitive hops, and grp:* source hubs
const workspace = {
  graph: {
    nodes: [
      { id: "grp:GTIG", kind: "source_group" },
      { id: "ASM-1@v1", kind: "assessment", assessment_id: "ASM-1", version: 1, is_active: true, evidence_refs: [{ id: "E1", source_ref: "https://example.com/report#sec1", snapshot_ref: "snapshots/shared-rep.md" }] },
      { id: "ASM-1#A1", kind: "assumption", assessment_id: "ASM-1", parent_id: "ASM-1@v1", is_active: true },
      { id: "ASM-2@v1", kind: "assessment", assessment_id: "ASM-2", version: 1, is_active: true },
      { id: "ASM-3@v1", kind: "assessment", assessment_id: "ASM-3", version: 1, is_active: true },
      { id: "ASM-4@v1", kind: "assessment", assessment_id: "ASM-4", version: 1, is_active: false },
      { id: "ASM-5@v1", kind: "assessment", assessment_id: "ASM-5", version: 1, is_active: true },
      { id: "ASM-6@v1", kind: "assessment", assessment_id: "ASM-6", version: 1, is_active: true },
      { id: "ASM-7@v1", kind: "assessment", assessment_id: "ASM-7", version: 1, is_active: true },
    ],
    edges: [
      { source: "grp:GTIG", target: "ASM-1@v1", rel: "source_group" },
      { source: "grp:GTIG", target: "ASM-4@v1", rel: "source_group" },
      { source: "ASM-1@v1", target: "ASM-1#A1", rel: "has_assumption" },
      { source: "ASM-1@v1", target: "ASM-2@v1", rel: "depends_on" },
      { source: "ASM-1#A1", target: "ASM-2@v1", rel: "depends_on" },
      { source: "ASM-1#A1", target: "ASM-5@v1", rel: "depends_on" },
      { source: "ASM-2@v1", target: "ASM-3@v1", rel: "supported_by" },
      { source: "ASM-2@v1", target: "ASM-4@v1", rel: "supported_by" },
      { source: "ASM-3@v1", target: "ASM-6@v1", rel: "challenges" },
      { source: "ASM-6@v1", target: "ASM-7@v1", rel: "refines" },
    ]
  }
};
const b1 = localBlast("ASM-1");
// Finds ASM-5 linked ONLY to ASM-1#A1, and does NOT propagate through `challenges` (ASM-6 -> ASM-7 stays excluded)
assert.deepStrictEqual(b1.impacted_ids, ["ASM-2", "ASM-3", "ASM-5"]);
assert.ok(b1.direct["ASM-2"]);
assert.ok(b1.direct["ASM-5"]);
assert.ok(b1.transitive["ASM-3"]);
assert.strictEqual(b1.transitive["ASM-4"], undefined);
assert.strictEqual(b1.transitive["ASM-6"], undefined);
assert.strictEqual(b1.transitive["ASM-7"], undefined);

// Direct challenge hit on ASM-3 surfaces ASM-6, and propagates through ASM-6's transitive `refines` edge to ASM-7 (matches compute_blast_radius)
const b3 = localBlast("ASM-3");
assert.deepStrictEqual(b3.impacted_ids, ["ASM-6", "ASM-7"]);
assert.ok(b3.direct["ASM-6"]);
assert.ok(b3.transitive["ASM-7"]);

// Snapshot ref and base URL matching via evidence_refs
const bSnap = localBlast("snapshots/shared-rep.md");
assert.ok(bSnap.direct["ASM-1"]);
assert.ok(bSnap.transitive["ASM-2"]);
assert.ok(bSnap.transitive["ASM-5"]);

const bUrl = localBlast("https://example.com/report");
assert.ok(bUrl.direct["ASM-1"]);

const bGrp = localBlast("grp:GTIG");
assert.deepStrictEqual(bGrp.impacted_ids, ["ASM-1", "ASM-2", "ASM-3", "ASM-5"]);
assert.ok(bGrp.direct["ASM-1"]);
assert.ok(bGrp.transitive["ASM-2"]);
assert.ok(bGrp.transitive["ASM-3"]);
assert.ok(bGrp.transitive["ASM-5"]);
assert.strictEqual(bGrp.direct["ASM-4"], undefined);
assert.strictEqual(bGrp.transitive["ASM-4"], undefined);

// 3) computeBlindAgreement flags opposite decision path as Divergent even at matching PHIA/conf
const cmp = computeBlindAgreement(
  { judgment: { ai_judgment: { estimative_probability: "realistic-possibility", analytic_confidence: "moderate" } }, decision_context: { if_leading_holds: "Keep separate." }, sat_artifacts: [] },
  { status: "ai-candidate", blind_path_map: { leading_index: 1, alternative_index: 0 } },
  { blindChoice: "path-0", blindChoiceSkipLikelihood: false, blindPhia: "realistic-possibility", blindConf: "moderate" }
);
assert.strictEqual(cmp.badge, "Divergent");

// 3b) resolveDecisionActions & computeBlindAgreement flip to if_alternative_holds on falsified/negative calls
const sampleDc = {
  if_leading_holds: "Interrupt sprint for emergency detections.",
  if_alternative_holds: "Keep current sprint intact and monitor.",
};
const falsifiedAct = resolveDecisionActions(sampleDc, false, "remote-chance", "falsified");
assert.strictEqual(falsifiedAct.primaryActLabel, "Recommended action");
assert.strictEqual(falsifiedAct.primaryActText, sampleDc.if_alternative_holds);
assert.strictEqual(falsifiedAct.secondarySummary, "If claim holds");
assert.deepStrictEqual(falsifiedAct.extraRows, [{ label: "If claim holds", text: sampleDc.if_leading_holds }]);

const unlikelyAct = resolveDecisionActions(sampleDc, false, "unlikely", null);
assert.strictEqual(unlikelyAct.primaryActText, sampleDc.if_alternative_holds);
assert.strictEqual(unlikelyAct.secondarySummary, "If claim holds");

const likelyAct = resolveDecisionActions(sampleDc, false, "likely", null);
assert.strictEqual(likelyAct.primaryActText, sampleDc.if_leading_holds);
assert.strictEqual(likelyAct.secondarySummary, "If alternative holds");

const rpAct = resolveDecisionActions(sampleDc, false, "realistic-possibility", null);
assert.strictEqual(rpAct.primaryActText, sampleDc.if_leading_holds);
assert.strictEqual(rpAct.secondarySummary, "If alternative holds");

const gapAct = resolveDecisionActions(
  { ...sampleDc, interim_posture: "Allow-list OAuth apps while collecting pivots." },
  true,
  null,
  null
);
assert.strictEqual(gapAct.primaryActLabel, "Safe interim action");
assert.strictEqual(gapAct.primaryActText, "Allow-list OAuth apps while collecting pivots.");

const negAligned = computeBlindAgreement(
  { judgment: { ai_judgment: { estimative_probability: "unlikely", analytic_confidence: "low" } }, decision_context: sampleDc, sat_artifacts: [] },
  { status: "ai-candidate", blind_path_map: { leading_index: 0, alternative_index: 1 } },
  { blindChoice: "path-1", blindChoiceSkipLikelihood: false, blindPhia: "unlikely", blindConf: "low" }
);
assert.strictEqual(negAligned.badge, "Aligned");

const negDivergent = computeBlindAgreement(
  { judgment: { ai_judgment: { estimative_probability: "unlikely", analytic_confidence: "low" } }, decision_context: sampleDc, sat_artifacts: [] },
  { status: "ai-candidate", blind_path_map: { leading_index: 0, alternative_index: 1 } },
  { blindChoice: "path-0", blindChoiceSkipLikelihood: false, blindPhia: "unlikely", blindConf: "low" }
);
assert.strictEqual(negDivergent.badge, "Divergent");

// 4) shouldShowEvidenceChecks / shouldShowKacChecks enforce Option A visibility rules
const activeMeta = { is_terminal: false };
const termMeta = { is_terminal: true };
const closedWi = { weighInOpen: false, decision: "endorse" };
const endorseWi = { weighInOpen: true, decision: "endorse" };
const amendWi = { weighInOpen: true, decision: "amend" };
const deferWi = { weighInOpen: true, decision: "defer" };
const rejectWi = { weighInOpen: true, decision: "reject" };
const retractWi = { weighInOpen: true, decision: "retract" };

// Passive reading -> hidden
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, closedWi, false, false, false), false);
assert.strictEqual(shouldShowKacChecks(activeMeta, closedWi, false, false, false, false), false);
// Terminal record -> always hidden
assert.strictEqual(shouldShowEvidenceChecks(termMeta, endorseWi, false, false, false), false);
assert.strictEqual(shouldShowEvidenceChecks(termMeta, endorseWi, true, false, false), false);
assert.strictEqual(shouldShowKacChecks(termMeta, endorseWi, false, false, false, false), false);
assert.strictEqual(shouldShowKacChecks(termMeta, endorseWi, true, false, false, false), false);
// Consumer view -> always hidden
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, endorseWi, false, true, false), false);
assert.strictEqual(shouldShowKacChecks(activeMeta, endorseWi, false, false, true, false), false);
// Read-only live Weigh-In -> hidden
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, endorseWi, false, false, true), false);
assert.strictEqual(shouldShowKacChecks(activeMeta, endorseWi, false, false, false, true), false);
// Blind Step 1 in read-only live demo -> evidence shown, KAC hidden
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, closedWi, true, false, true), true);
assert.strictEqual(shouldShowKacChecks(activeMeta, closedWi, true, false, false, true), false);
// Light blind writable/static -> both shown; strict blind -> KAC hidden
assert.strictEqual(shouldShowKacChecks(activeMeta, closedWi, true, false, false, false), true);
assert.strictEqual(shouldShowKacChecks(activeMeta, closedWi, true, true, false, false), false);
// Transparent Weigh-In endorse/amend -> both shown
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, endorseWi, false, false, false), true);
assert.strictEqual(shouldShowEvidenceChecks(activeMeta, amendWi, false, false, false), true);
assert.strictEqual(shouldShowKacChecks(activeMeta, endorseWi, false, false, false, false), true);
assert.strictEqual(shouldShowKacChecks(activeMeta, amendWi, false, false, false, false), true);
// Transparent Weigh-In defer/reject/retract -> both hidden
for (const wi of [deferWi, rejectWi, retractWi]) {
  assert.strictEqual(shouldShowEvidenceChecks(activeMeta, wi, false, false, false), false);
  assert.strictEqual(shouldShowKacChecks(activeMeta, wi, false, false, false, false), false);
}
console.log("JS_OK");
"""
        run_js = subprocess.run([node, "-e", harness], capture_output=True, text=True)
        self.assertEqual(run_js.returncode, 0, run_js.stderr)
        self.assertIn("JS_OK", run_js.stdout)

        # Contract checks for More menu view switching, active state, clipboard fallback, citation expand, and Enter key
        self.assertIn('if (currentTab !== "workbench") switchTab("workbench");', main_js)
        self.assertIn('role="menuitemradio" aria-checked=', main_js)
        self.assertIn('document.execCommand("copy")', main_js)
        self.assertIn("st.showAllEvidence = true;", main_js)
        self.assertIn('ev.target.id === "blastInput" && ev.key === "Enter"', main_js)
        for needle in (
            "weighInVerifyEv",
            "weighInVerifyKac",
            "evDrawerMeta",
            "kacDrawerMeta",
            "toggle-ev-chip",
            "toggle-kac-chip",
            "jump-chk",
            "RATIONALE_PROMPT",
            "Rationale for agreeing *",
            "Competing explanation considered (optional)",
            "pivotal source (decisive in ACH",
            "EDGE_IMPACT_LABEL",
            "gShowUnlinked",
            "gShowAllAssumptions",
            "gFocusSelected",
            "graphStandaloneTray",
            "blastSuggestions",
        ):
            self.assertIn(needle, main_js)


if __name__ == "__main__":
    unittest.main()
