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
        host, port = srv.server_address[:2]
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
            _, url, ctx = self._start_server(work)
            self.assertFalse(ctx["read_only"])
            hdr = {"X-Ashlar-Token": ctx["csrf_token"]}

            # Workspace index & graph
            code_ws, _, raw_ws = _http_request(url, "GET", "/api/workspace")
            self.assertEqual(code_ws, 200)
            ws = json.loads(raw_ws.decode("utf-8"))
            self.assertEqual(len(ws["items"]), 7)
            node_ids = {n["id"] for n in ws["graph"]["nodes"]}
            self.assertIn("ASM-2026-002#A3", node_ids)
            self.assertIn("grp:GTIG", node_ids)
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
            self.assertEqual(stats_no["count"], 7)
            self.assertEqual(stats_no["snapshot_count"], 0)
            html_no = out_no_snap.read_text(encoding="utf-8")
            m = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_no, re.S)
            self.assertIsNotNone(m)
            bundle_no = json.loads(m.group(1))
            self.assertNotIn("snapshots", bundle_no["records"]["ASM-2026-002@v1"])

            _, stats_yes = ashlar_web.export_workspace_html(EXAMPLES_DIR, out_with_snap, include_snapshots=True)
            self.assertGreater(stats_yes["snapshot_count"], 0)
            html_yes = out_with_snap.read_text(encoding="utf-8")
            m2 = re.search(r'<script id="ashlar-static-bundle" type="application/json">(.*?)</script>', html_yes, re.S)
            self.assertIsNotNone(m2)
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


if __name__ == "__main__":
    unittest.main()
