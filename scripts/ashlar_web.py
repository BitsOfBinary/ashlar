#!/usr/bin/env python3
"""Local-first, zero-dependency HTML workbench and static exporter for Ashlar (v0.1.0).

Pure Python 3.10+ standard library module powering:
  - `cti_assess.py serve`       Localhost-only (127.0.0.1) REST server with CSRF guard,
                                automatic read-only protection on reference suites, and
                                live write-through to canonical cti_assess functions.
  - `cti_assess.py export-html` Single-file, offline-capable HTML snapshot with safe JSON
                                embedding, optional L2 snapshots, and TLP reminders.
"""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import re
import secrets
import sys
import threading
import urllib.parse
import webbrowser
from collections import defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cti_assess  # noqa: E402

VALID_UI_VIEWS: set[str] = {"strict-blind", "light-blind", "full", "consumer"}
MAX_POST_BYTES = 2 * 1024 * 1024
UNREVIEWED_GATE_STATUSES: set[str] = {
    "ai-candidate",
    "in-review",
    "needs-review",
    "collection-gap",
}
SENSITIVE_CLEARANCES: set[str] = {"internal-draft", "team-internal", "tlp-red"}
SENSITIVE_TLP_MARKS: set[str] = {"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"}
DECEPTION_DIM_PATHS: tuple[tuple[str, str], ...] = (
    ("mom", "motive"),
    ("mom", "opportunity"),
    ("mom", "means"),
    ("", "pop"),
    ("", "moses"),
    ("", "eve"),
)
GRAPH_SAFE_OUT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.json$")


def _is_protected_reference_dir(directory: Path) -> bool:
    """Return True if directory resolves to (or inside) examples/ or tests/fixtures/."""
    resolved = directory.resolve()
    for protected in (
        cti_assess.BASE_DIR / "examples",
        cti_assess.BASE_DIR / "tests" / "fixtures",
    ):
        p_res = protected.resolve()
        if resolved == p_res or resolved.is_relative_to(p_res):
            return True
    return False


def _refresh_index(directory: Path) -> None:
    """Rebuild <directory>/index.jsonl atomically from disk records."""
    if not directory.is_dir():
        return
    files = cti_assess.discover_assessment_files(directory)
    lines: list[str] = []
    for p in files:
        l0 = cti_assess.build_l0_entry(cti_assess.load_record(p), p, base_dir=directory)
        lines.append(json.dumps(l0, ensure_ascii=False, separators=(",", ":")))
    cti_assess._atomic_write_text(
        directory / "index.jsonl",
        "\n".join(lines) + ("\n" if lines else ""),
    )


def _find_assessment_file(
    directory: Path,
    assessment_id: str,
    version: int | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Locate an assessment file by ID (and optional version), preferring highest active version."""
    matches: list[tuple[int, bool, Path, dict[str, Any]]] = []
    for p in cti_assess.discover_assessment_files(directory):
        rec = cti_assess.load_record(p)
        if rec.get("assessment_id") != assessment_id:
            continue
        ver = int(rec.get("version", 1))
        if version is not None and ver != version:
            continue
        is_active = rec.get("status") not in cti_assess.INACTIVE_STATUSES
        matches.append((ver, is_active, p, rec))
    if not matches:
        suffix = f"@v{version}" if version is not None else ""
        raise FileNotFoundError(f"Assessment '{assessment_id}{suffix}' not found in '{directory}'.")
    if version is None:
        active = [m for m in matches if m[1]]
        pool = active if active else matches
        pool.sort(key=lambda item: item[0], reverse=True)
        _, _, p, rec = pool[0]
        return p, rec
    matches.sort(key=lambda item: item[0], reverse=True)
    _, _, p, rec = matches[0]
    return p, rec


def _hydrate_ach_rows(art: dict[str, Any], assessment_path: Path) -> list[dict[str, Any]]:
    """Return deep-copied ACH matrix rows from inline or referenced workpaper."""
    try:
        rows, _ = cti_assess.load_ach_matrix(art, assessment_path)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError):
        return []
    return copy.deepcopy(rows) if isinstance(rows, list) else []


def _rel_display_path(assessment_path: Path, base_dir: Path | None) -> str:
    if base_dir is not None:
        try:
            return assessment_path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    return assessment_path.name


def _mask_decision_context_blind(dec_ctx: dict[str, Any], aid: str) -> None:
    """Replace leading/alternative keys with deterministically randomized blind_paths."""
    dec_ctx.pop("consumer_outcome", None)
    leading_text = dec_ctx.pop("if_leading_holds", None)
    alt_text = dec_ctx.pop("if_alternative_holds", None)
    if leading_text and alt_text:
        if hashlib.sha256(aid.encode("utf-8")).digest()[0] % 2 == 1:
            path_a, path_b = alt_text, leading_text
        else:
            path_a, path_b = leading_text, alt_text
        dec_ctx["blind_paths"] = [
            {"label": "Decision Path A", "text": path_a},
            {"label": "Decision Path B", "text": path_b},
        ]
    elif leading_text or alt_text:
        dec_ctx["blind_paths"] = [
            {"label": "Decision Path", "text": leading_text or alt_text},
        ]


def _compute_source_breakdown(data: dict[str, Any]) -> dict[str, Any]:
    """Summarize evidence sources neutrally so unique_source_count is self-explanatory."""
    by_group: dict[str, int] = defaultdict(int)
    ungrouped = 0
    baseline_context = 0
    derived = 0
    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        sg = ev.get("source_grading") if isinstance(ev.get("source_grading"), dict) else {}
        if sg.get("derived_from"):
            derived += 1
        if ev.get("observation_kind") == "baseline-context":
            baseline_context += 1
            continue
        grp = ev.get("source_group")
        if isinstance(grp, str) and grp.strip():
            by_group[grp.strip()] += 1
        else:
            ungrouped += 1
    return {
        "groups": dict(sorted(by_group.items())),
        "ungrouped_count": ungrouped,
        "baseline_context_count": baseline_context,
        "derived_count": derived,
    }


def _enrich_l0_with_questions(items: list[dict[str, Any]], base_dir: Path) -> list[dict[str, Any]]:
    """Attach neutral claim.question in memory for queue rail labels without mutating index.jsonl."""
    enriched: list[dict[str, Any]] = []
    for item in items:
        copy_item = dict(item)
        rel = copy_item.get("path")
        if isinstance(rel, str) and rel and not copy_item.get("question"):
            try:
                fp = (base_dir / rel).resolve()
                if fp.is_file() and fp.is_relative_to(base_dir.resolve()):
                    rec = cti_assess.load_record(fp)
                    q = (rec.get("claim") or {}).get("question")
                    if isinstance(q, str) and q.strip():
                        copy_item["question"] = q.strip()
            except Exception:
                pass
        enriched.append(copy_item)
    return enriched


def build_ui_assessment_payload(
    data: dict[str, Any],
    assessment_path: Path,
    view: str = "strict-blind",
    *,
    base_dir: Path | None = None,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> dict[str, Any]:
    """Project an assessment into a UI payload enforcing canonical blind visibility rules."""
    if view not in VALID_UI_VIEWS:
        raise ValueError(f"Invalid view '{view}'. Allowed: {sorted(VALID_UI_VIEWS)}")

    aid = str(data["assessment_id"])
    ver = int(data.get("version", 1))
    status = str(data.get("status") or "")
    is_blind = view in {"strict-blind", "light-blind"}
    is_strict = view == "strict-blind"
    is_consumer = view == "consumer"
    is_standalone_critique = cti_assess._is_standalone_critique(data)
    ver_profile = cti_assess.get_verification_profile(data)
    unique_source_count = cti_assess.compute_unique_source_count(data)
    rel_path = _rel_display_path(assessment_path, base_dir)
    lock_timestamp = data.get("updated_at") or data.get("created_at")
    needs_blind_gate = status in UNREVIEWED_GATE_STATUSES
    default_blind_view = "light-blind" if ver_profile == "lightweight" else "strict-blind"

    tg = data.get("team_governance") if isinstance(data.get("team_governance"), dict) else {}
    req_reviewers = tg.get("required_reviewers")
    quorum_required = (
        int(req_reviewers)
        if isinstance(req_reviewers, int) and not isinstance(req_reviewers, bool) and req_reviewers > 1
        else 1
    )
    post_flag_reviewers = sorted(cti_assess._count_post_flag_substantive_reviewers(data.get("reviews") or []))

    rec = copy.deepcopy(data)

    # Hydrate ACH matrices once before masking
    for art in rec.get("sat_artifacts") or []:
        if isinstance(art, dict) and art.get("technique") == "ach":
            art["_matrix_rows"] = _hydrate_ach_rows(art, assessment_path)
            art.pop("evidence_matrix", None)

    if is_blind:
        claim_obj = rec.get("claim")
        if isinstance(claim_obj, dict):
            claim_obj.pop("statement", None)
            claim_obj.pop("narrative", None)

        rec["judgment"] = {
            "ai_judgment": None,
            "effective_judgment": {
                "estimative_probability": None,
                "analytic_confidence": None,
                "confidence_rationale": None,
                "set_by": None,
            },
            "ai_signal": None,
            "calibration": None,
        }

        dec_ctx = rec.get("decision_context")
        if isinstance(dec_ctx, dict):
            _mask_decision_context_blind(dec_ctx, aid)

        for ev in rec.get("evidence") or []:
            if isinstance(ev, dict):
                ev["verified_by_human"] = False

        if is_strict:
            for gap in rec.get("collection_gaps") or []:
                if isinstance(gap, dict) and isinstance(gap.get("resolves"), list):
                    gap["resolves"] = [
                        "[masked-hypothesis]" if r in cti_assess.VALID_CLUSTER_RELATIONSHIPS else r
                        for r in gap["resolves"]
                    ]

        prov = rec.get("provenance")
        if isinstance(prov, dict):
            prov.pop("routing_rationale", None)
            if is_strict:
                prov.pop("skill_chain", None)

        rec.pop("interop", None)
        rec.pop("reviews", None)

        if is_strict and isinstance(rec.get("links"), list):
            rec["links"] = [
                {
                    "relationship": "[linked]",
                    "target_type": lk.get("target_type"),
                    "target_id": lk.get("target_id"),
                }
                for lk in rec["links"]
                if isinstance(lk, dict)
            ]

        masked_sats: list[dict[str, Any]] = []
        for art in rec.get("sat_artifacts") or []:
            if not isinstance(art, dict):
                continue
            tech = art.get("technique")
            if tech == "quality-of-info":
                if is_strict:
                    art.pop("overall_quality", None)
                masked_sats.append(art)
            elif tech == "ach":
                art.pop("diagnostic_summary", None)
                art.pop("leading_hypothesis_id", None)
                for h in art.get("hypotheses") or []:
                    if isinstance(h, dict):
                        h.pop("inconsistency_score", None)
                orig_sens = art.pop("sensitivity", None)
                if not is_strict and isinstance(orig_sens, dict):
                    art["sensitivity"] = {
                        "pivotal_evidence_refs": list(orig_sens.get("pivotal_evidence_refs") or [])
                    }
                clean_rows: list[dict[str, Any]] = []
                for row in art.get("_matrix_rows") or []:
                    if not isinstance(row, dict):
                        continue
                    if is_strict:
                        r_out: dict[str, Any] = {
                            "evidence_ref": row.get("evidence_ref"),
                            "weight": row.get("weight"),
                        }
                        if row.get("independence_group"):
                            r_out["independence_group"] = row["independence_group"]
                        clean_rows.append(r_out)
                    else:
                        r_out = {
                            "evidence_ref": row.get("evidence_ref"),
                            "weight": row.get("weight"),
                            "scores": copy.deepcopy(row.get("scores") or {}),
                            "ai_reasoning": row.get("ai_reasoning") or "",
                        }
                        if row.get("independence_group"):
                            r_out["independence_group"] = row["independence_group"]
                        clean_rows.append(r_out)
                art["_matrix_rows"] = clean_rows
                masked_sats.append(art)
            elif tech == "cluster-diamond":
                art.pop("relationship_hypothesis", None)
                art.pop("diagnostic_summary", None)
                if is_strict and isinstance(art.get("vertices"), dict):
                    for vobj in art["vertices"].values():
                        if isinstance(vobj, dict):
                            vobj["alignment"] = None
                masked_sats.append(art)
            elif tech == "scenario-foresight":
                sc_list = list(art.get("scenarios") or [])
                sc_list.sort(
                    key=lambda sc: hashlib.sha256(
                        f"{aid}:{sc.get('id', '')}".encode("utf-8")
                    ).digest()
                )
                for sc in sc_list:
                    if isinstance(sc, dict):
                        sc.pop("framing", None)
                art["scenarios"] = sc_list
                masked_sats.append(art)
            elif tech == "chronology":
                art.pop("diagnostic_summary", None)
                masked_sats.append(art)
            elif tech == "deception-check":
                art.pop("overall_deception_likelihood", None)
                art.pop("diagnostic_summary", None)
                if is_strict:
                    for parent_key, child_key in DECEPTION_DIM_PATHS:
                        container = art.get(parent_key) if parent_key else art
                        if isinstance(container, dict) and isinstance(container.get(child_key), dict):
                            container[child_key]["rating"] = None
                    art.pop("indicators_of_deception", None)
                masked_sats.append(art)
            elif tech == "kac":
                assumps = art.get("assumptions") or []
                if is_strict:
                    frag_counts: dict[str, int] = defaultdict(int)
                    for a in assumps:
                        if isinstance(a, dict):
                            frag_counts[str(a.get("fragility") or "unknown")] += 1
                    art["assumptions"] = []
                    art["_strict_hidden_count"] = len(assumps)
                    art["_strict_fragility_counts"] = {
                        k: frag_counts[k]
                        for k in ("high", "medium", "low")
                        if frag_counts.get(k)
                    }
                else:
                    clean_a: list[dict[str, Any]] = []
                    for a in assumps:
                        if isinstance(a, dict):
                            clean_a.append(
                                {
                                    "id": a.get("id"),
                                    "statement": a.get("statement"),
                                    "fragility": a.get("fragility"),
                                    "status": a.get("status"),
                                }
                            )
                    art["assumptions"] = clean_a
                masked_sats.append(art)
            elif tech == "devils-advocacy":
                if is_standalone_critique:
                    masked_sats.append(art)
                elif not is_strict:
                    masked_sats.append({"technique": "devils-advocacy", "_blind_hidden": True})
            elif tech == "indicators-signposts":
                clean_sp: list[dict[str, Any]] = []
                for sp in art.get("signposts") or []:
                    if isinstance(sp, dict):
                        entry: dict[str, Any] = {
                            "id": sp.get("id"),
                            "observable": sp.get("observable"),
                        }
                        if sp.get("query_or_monitor_ref"):
                            entry["query_or_monitor_ref"] = sp["query_or_monitor_ref"]
                        clean_sp.append(entry)
                art["signposts"] = clean_sp
                masked_sats.append(art)
            else:
                masked_sats.append(art)
        rec["sat_artifacts"] = masked_sats

    elif is_consumer:
        judgment = rec.get("judgment")
        if isinstance(judgment, dict):
            judgment.pop("ai_judgment", None)
            judgment.pop("ai_signal", None)
        prov = rec.get("provenance")
        if isinstance(prov, dict):
            prov.pop("routing_rationale", None)
        rec["sat_artifacts"] = [
            art
            for art in (rec.get("sat_artifacts") or [])
            if isinstance(art, dict)
            and art.get("technique") in {"quality-of-info", "kac", "indicators-signposts"}
        ]
    else:
        # full view: annotate effective cell scores alongside original AI scores
        for art in rec.get("sat_artifacts") or []:
            if isinstance(art, dict) and art.get("technique") == "ach":
                hyps = art.get("hypotheses") or []
                rows = art.get("_matrix_rows") or []
                for row in rows:
                    if isinstance(row, dict) and isinstance(row.get("scores"), dict):
                        eff_scores: dict[str, str] = {}
                        for h in hyps:
                            if isinstance(h, dict) and h.get("id") in row["scores"]:
                                try:
                                    eff_scores[h["id"]] = cti_assess.effective_cell_score(row, h["id"])
                                except (KeyError, TypeError):
                                    eff_scores[h["id"]] = row["scores"][h["id"]]
                        row["_effective_scores"] = eff_scores

    markdown = cti_assess.render_markdown(
        data,
        assessment_path,
        blind=(view == "strict-blind"),
        light_blind=(view == "light-blind"),
        consumer=(view == "consumer"),
    )

    meta = {
        "assessment_id": aid,
        "version": ver,
        "key": f"{aid}@v{ver}",
        "path": rel_path,
        "view": view,
        "status": status,
        "tier": data.get("tier"),
        "verification_profile": ver_profile,
        "unique_source_count": unique_source_count,
        "source_breakdown": _compute_source_breakdown(data),
        "needs_blind_gate": needs_blind_gate,
        "default_blind_view": default_blind_view,
        "lock_timestamp": lock_timestamp,
        "is_terminal": status in cti_assess.TERMINAL_STATUSES,
        "is_standalone_critique": is_standalone_critique,
        "quorum_required": quorum_required,
        "quorum_reviewers": post_flag_reviewers,
        "phia_options": [
            {"id": k, "label": cti_assess.PHIA_DISPLAY[k], "midpoint": cti_assess.PHIA_MIDPOINTS[k]}
            for k in cti_assess.PHIA_ORDER
        ],
        "confidence_options": list(cti_assess.CONFIDENCE_ORDER.keys()),
        "clearance_options": sorted(cti_assess.VALID_DISSEMINATION_CLEARANCES),
        "assumption_statuses": sorted(cti_assess.VALID_ASSUMPTION_STATUSES),
        "weight_multipliers": dict(cti_assess.WEIGHT_MULTIPLIERS),
        "score_penalties": dict(cti_assess.SCORE_PENALTIES),
    }
    return {"record": rec, "markdown": markdown, "meta": meta}


def _hydrate_single_snapshot(
    data: dict[str, Any],
    assessment_path: Path,
    ev_id: str,
    *,
    allow_unverified: bool = False,
    max_snapshot_bytes: int = cti_assess.DEFAULT_MAX_SNAPSHOT_BYTES,
) -> dict[str, Any]:
    """Hydrate a single evidence item's L2 snapshot/workpaper safely as inert text."""
    ev_match = next(
        (e for e in (data.get("evidence") or []) if isinstance(e, dict) and e.get("id") == ev_id),
        None,
    )
    if ev_match is None:
        raise FileNotFoundError(f"Evidence item '{ev_id}' not found on {data.get('assessment_id')}.")

    hash_error: str | None = None
    verified = False
    try:
        proj = cti_assess.build_l2_projection(
            data,
            assessment_path,
            verify_hashes=not allow_unverified,
            max_snapshot_bytes=max_snapshot_bytes,
            evidence_ids={ev_id},
        )
    except ValueError as exc:
        if allow_unverified:
            raise
        hash_error = str(exc)
        proj = cti_assess.build_l2_projection(
            data,
            assessment_path,
            verify_hashes=False,
            max_snapshot_bytes=max_snapshot_bytes,
            evidence_ids={ev_id},
        )

    ev_proj = next(
        (e for e in (proj.get("evidence") or []) if isinstance(e, dict) and e.get("id") == ev_id),
        {},
    )
    verified = bool(ev_proj.get("_snapshot_hash_verified")) and hash_error is None
    raw_content = ev_proj.get("_hydrated_snapshot")
    if isinstance(raw_content, (dict, list)):
        content_text = json.dumps(raw_content, indent=2, ensure_ascii=False)
    elif raw_content is None:
        content_text = None
    else:
        content_text = str(raw_content)

    raw_wp = ev_proj.get("_hydrated_workpaper")
    if isinstance(raw_wp, (dict, list)):
        wp_text = json.dumps(raw_wp, indent=2, ensure_ascii=False)
    elif raw_wp is None:
        wp_text = None
    else:
        wp_text = str(raw_wp)

    return {
        "assessment_id": data.get("assessment_id"),
        "version": int(data.get("version", 1)),
        "evidence_id": ev_id,
        "snapshot_ref": ev_match.get("snapshot_ref"),
        "content_hash": ev_match.get("content_hash"),
        "captured_at": ev_match.get("captured_at"),
        "verified": verified,
        "hash_error": hash_error,
        "missing": bool(ev_proj.get("_snapshot_missing")),
        "same_as": ev_proj.get("_hydrated_snapshot_same_as"),
        "truncated": bool(ev_proj.get("_snapshot_truncated")),
        "total_bytes": ev_proj.get("_snapshot_total_bytes"),
        "content": content_text,
        "workpaper_ref": ev_match.get("workpaper_ref"),
        "workpaper_content": wp_text,
        "workpaper_missing": bool(ev_proj.get("_workpaper_missing")),
        "untrusted_notice": cti_assess.L2_SECURITY_NOTICE,
    }


def _assign_graph_layout(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    """Assign deterministic layered (x, y) coordinates for readable SVG rendering."""
    incoming_from_asm: set[str] = set()
    outgoing_to_asm: set[str] = set()
    node_by_id = {n["id"]: n for n in nodes}
    for e in edges:
        if e["rel"] in {"depends_on", "cites_assessment", "supported_by", "contradicts", "challenges", "refines", "supersedes"}:
            src_n = node_by_id.get(e["source"])
            tgt_n = node_by_id.get(e["target"])
            if tgt_n and tgt_n["kind"] == "assessment":
                if src_n and src_n["kind"] in {"assessment", "assumption"}:
                    incoming_from_asm.add(tgt_n["id"])
                    if src_n["kind"] == "assessment":
                        outgoing_to_asm.add(src_n["id"])

    cols: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for n in nodes:
        kind = n["kind"]
        if kind == "source_group":
            col = 0
        elif kind == "assumption":
            col = 2
        elif kind == "external":
            col = 4
        elif kind == "assessment":
            if n["id"] in incoming_from_asm and n["id"] not in outgoing_to_asm:
                col = 3
            elif n["id"] in outgoing_to_asm:
                col = 1
            else:
                col = 3 if not n.get("is_active") else 1
        else:
            col = 3
        cols[col].append(n)

    used_cols = sorted(cols.keys())
    col_x = {c: 130 + idx * 215 for idx, c in enumerate(used_cols)}
    max_rows = max((len(cols[c]) for c in used_cols), default=1)
    canvas_h = max(380, max_rows * 92 + 70)
    for c in used_cols:
        items = sorted(cols[c], key=lambda item: item["id"])
        step = max(84, (canvas_h - 60) / max(len(items), 1))
        start_y = (canvas_h - step * (len(items) - 1)) / 2 if len(items) > 1 else canvas_h / 2
        for i, item in enumerate(items):
            item["x"] = col_x[c]
            item["y"] = round(start_y + i * step)


def build_workspace_graph(
    directory: Path,
    *,
    active_only: bool = False,
) -> dict[str, Any]:
    """Build node-link topology of assessments, #A# anchors, source groups, and links."""
    files = cti_assess.discover_assessment_files(directory)
    records: list[tuple[Path, dict[str, Any]]] = []
    for p in files:
        rec = cti_assess.load_record(p)
        if active_only and rec.get("status") in cti_assess.INACTIVE_STATUSES:
            continue
        records.append((p, rec))

    nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()
    active_node_by_aid: dict[str, str] = {}
    latest_node_by_aid: dict[str, tuple[int, str]] = {}

    def _add_edge(src: str, tgt: str, rel: str, label: str = "", note: str = "") -> None:
        key = (src, tgt, rel)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({"source": src, "target": tgt, "rel": rel, "label": label or rel, "note": note})

    for p, rec in records:
        aid = str(rec["assessment_id"])
        ver = int(rec.get("version", 1))
        node_id = f"{aid}@v{ver}"
        status = str(rec.get("status") or "")
        is_active = status not in cti_assess.INACTIVE_STATUSES
        if is_active:
            cur = active_node_by_aid.get(aid)
            if cur is None or ver > int(cur.rsplit("@v", 1)[1]):
                active_node_by_aid[aid] = node_id
        prev_latest = latest_node_by_aid.get(aid)
        if prev_latest is None or ver > prev_latest[0]:
            latest_node_by_aid[aid] = (ver, node_id)

        claim = rec.get("claim") or {}
        derived_cnt = sum(
            1
            for ev in (rec.get("evidence") or [])
            if isinstance(ev, dict) and ((ev.get("source_grading") or {}).get("derived_from") or [])
        )
        # Keep unreviewed titles neutral (prefer explicit title or short question)
        display_title = (
            claim.get("title")
            or (claim.get("question") if status in UNREVIEWED_GATE_STATUSES else claim.get("statement"))
            or claim.get("type", "")
        )
        nodes_map[node_id] = {
            "id": node_id,
            "assessment_id": aid,
            "version": ver,
            "kind": "assessment",
            "label": f"{aid} (v{ver})",
            "sub": str(display_title)[:44],
            "status": status,
            "tier": rec.get("tier"),
            "claim_type": claim.get("type"),
            "unique_source_count": cti_assess.compute_unique_source_count(rec),
            "derived_count": derived_cnt,
            "is_active": is_active,
            "path": _rel_display_path(p, directory),
        }

    def _resolve_target_node(target_id: str, target_type: str | None = None) -> str:
        norm = cti_assess._normalize_stix_ref(target_id)
        base_id, ver, anchor = cti_assess._parse_versioned_target(norm)
        if target_type == "assumption" or (anchor and base_id in latest_node_by_aid):
            anchor_node_id = f"{base_id}#{anchor}" if anchor else f"{base_id}"
            if anchor_node_id not in nodes_map:
                nodes_map[anchor_node_id] = {
                    "id": anchor_node_id,
                    "assessment_id": base_id,
                    "kind": "assumption",
                    "label": anchor_node_id,
                    "sub": "Assumption anchor",
                    "fragility": "unknown",
                    "status": "unverified",
                    "parent_id": active_node_by_aid.get(base_id) or (latest_node_by_aid[base_id][1] if base_id in latest_node_by_aid else None),
                }
            return anchor_node_id
        if target_type == "assessment" or base_id in latest_node_by_aid:
            if ver is not None and f"{base_id}@v{ver}" in nodes_map:
                return f"{base_id}@v{ver}"
            if base_id in active_node_by_aid:
                return active_node_by_aid[base_id]
            if base_id in latest_node_by_aid:
                return latest_node_by_aid[base_id][1]
        ext_id = f"ext:{norm}"
        if ext_id not in nodes_map:
            nodes_map[ext_id] = {
                "id": ext_id,
                "kind": "external",
                "label": norm[:32],
                "sub": target_type or "external",
            }
        return ext_id

    sg_edges_acc: dict[tuple[str, str], list[str]] = defaultdict(list)

    for _, rec in records:
        aid = str(rec["assessment_id"])
        ver = int(rec.get("version", 1))
        node_id = f"{aid}@v{ver}"
        is_active = rec.get("status") not in cti_assess.INACTIVE_STATUSES

        # Source group hubs + internal://assessments/ evidence citations
        for ev in rec.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            ev_id = str(ev.get("id") or "?")
            sg = ev.get("source_group")
            if isinstance(sg, str) and sg.strip():
                sg_clean = sg.strip()
                sg_node_id = f"grp:{sg_clean}"
                if sg_node_id not in nodes_map:
                    nodes_map[sg_node_id] = {
                        "id": sg_node_id,
                        "kind": "source_group",
                        "label": f"grp:{sg_clean}",
                        "sub": "Source publisher hub",
                        "source_group": sg_clean,
                    }
                sg_edges_acc[(sg_node_id, node_id)].append(ev_id)

            sref = str(ev.get("source_ref") or "")
            if sref.startswith("internal://assessments/"):
                inner = sref[len("internal://assessments/"):]
                t_node = _resolve_target_node(inner, "assessment")
                if t_node != node_id:
                    _add_edge(t_node, node_id, "cites_assessment", f"ev:{ev_id}")

        # Local KAC assumption anchors on active records
        if is_active:
            for art in rec.get("sat_artifacts") or []:
                if isinstance(art, dict) and art.get("technique") == "kac":
                    for a in art.get("assumptions") or []:
                        if isinstance(a, dict) and isinstance(a.get("id"), str) and a["id"]:
                            a_node_id = f"{aid}#{a['id']}"
                            frag = str(a.get("fragility") or "unknown")
                            nodes_map[a_node_id] = {
                                "id": a_node_id,
                                "assessment_id": aid,
                                "assumption_id": a["id"],
                                "kind": "assumption",
                                "label": a_node_id,
                                "sub": f"{frag.upper()} KAC ({a.get('status') or 'unverified'})",
                                "fragility": frag,
                                "status": str(a.get("status") or "unverified"),
                                "parent_id": node_id,
                            }
                            _add_edge(node_id, a_node_id, "has_assumption", "kac")

        # Directional links[]
        for lk in rec.get("links") or []:
            if not isinstance(lk, dict):
                continue
            rel = str(lk.get("relationship") or "depends_on")
            tid = str(lk.get("target_id") or "")
            ttype = str(lk.get("target_type") or "")
            if not tid:
                continue
            t_node = _resolve_target_node(tid, ttype)
            if rel == "supersedes":
                _add_edge(t_node, node_id, rel, "supersedes", str(lk.get("note") or ""))
            else:
                _add_edge(t_node, node_id, rel, rel, str(lk.get("note") or ""))

    for (sg_node_id, asm_node_id), ev_ids in sorted(sg_edges_acc.items()):
        lbl = f"{ev_ids[0]}..{ev_ids[-1]}" if len(ev_ids) > 2 else ",".join(ev_ids)
        _add_edge(sg_node_id, asm_node_id, "source_group", lbl)

    nodes = list(nodes_map.values())
    _assign_graph_layout(nodes, edges)
    max_x = max((n.get("x", 0) for n in nodes), default=600)
    max_y = max((n.get("y", 0) for n in nodes), default=360)
    return {
        "nodes": nodes,
        "edges": edges,
        "width": max(860, max_x + 150),
        "height": max(380, max_y + 80),
    }


def _detect_tlp_warning(files: list[Path]) -> str | None:
    """Return a TLP dissemination reminder if any exported record carries restricted markings."""
    flagged: list[str] = []
    for p in files:
        rec = cti_assess.load_record(p)
        aid = str(rec.get("assessment_id") or p.name)
        tg = rec.get("team_governance") if isinstance(rec.get("team_governance"), dict) else {}
        clr = str(tg.get("dissemination_clearance") or "")
        reasons: list[str] = []
        if clr in SENSITIVE_CLEARANCES:
            reasons.append(clr)
        ev_tlps = sorted(
            {
                str(ev.get("tlp")).strip()
                for ev in (rec.get("evidence") or [])
                if isinstance(ev, dict) and str(ev.get("tlp") or "").strip() in SENSITIVE_TLP_MARKS
            }
        )
        reasons.extend(ev_tlps)
        if reasons:
            flagged.append(f"{aid} ({', '.join(reasons)})")
    if not flagged:
        return None
    preview = ", ".join(flagged[:5])
    more = f" (+{len(flagged) - 5} more)" if len(flagged) > 5 else ""
    return (
        f"TLP NOTICE: Exported HTML includes restricted clearance/TLP markings: {preview}{more}. "
        "Confirm recipient authorization before sharing."
    )


def _safe_json_for_script(payload: Any) -> str:
    """Serialize JSON safely for embedding inside an HTML <script type='application/json'> tag."""
    return (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _render_spa_html(boot_config: dict[str, Any], static_bundle: dict[str, Any] | None = None) -> str:
    boot_json = _safe_json_for_script(boot_config)
    bundle_tag = ""
    if static_bundle is not None:
        bundle_json = _safe_json_for_script(static_bundle)
        bundle_tag = f'<script id="ashlar-static-bundle" type="application/json">{bundle_json}</script>'
    return _SPA_HTML_TEMPLATE.replace("__ASHLAR_BOOT_JSON__", boot_json).replace(
        "__ASHLAR_STATIC_BUNDLE_TAG__", bundle_tag
    )


def export_workspace_html(
    target_path: Path,
    output_path: Path | None = None,
    *,
    active_only: bool = False,
    include_snapshots: bool = False,
    max_snapshot_bytes: int = cti_assess.DEFAULT_MAX_SNAPSHOT_BYTES,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> tuple[str, dict[str, Any]]:
    """Build a portable, offline single-file HTML bundle of assessment(s)."""
    files = cti_assess.discover_assessment_files(target_path)
    if not files:
        raise FileNotFoundError(f"No assessment JSON files found at '{target_path}'.")
    base_dir = target_path if target_path.is_dir() else target_path.parent
    tlp_warning = _detect_tlp_warning(files)

    l0_entries: list[dict[str, Any]] = []
    records_bundle: dict[str, Any] = {}
    exported_files: list[Path] = []
    snapshot_count = 0

    for p in files:
        rec = cti_assess.load_record(p)
        if active_only and rec.get("status") in cti_assess.INACTIVE_STATUSES:
            continue
        exported_files.append(p)
        aid = str(rec["assessment_id"])
        ver = int(rec.get("version", 1))
        key = f"{aid}@v{ver}"
        l0_entry = cti_assess.build_l0_entry(rec, p, base_dir=base_dir)
        q_text = (rec.get("claim") or {}).get("question")
        if isinstance(q_text, str) and q_text.strip():
            l0_entry["question"] = q_text.strip()
        l0_entries.append(l0_entry)
        views: dict[str, Any] = {}
        for vname in ("strict-blind", "light-blind", "full", "consumer"):
            views[vname] = build_ui_assessment_payload(
                rec, p, view=vname, base_dir=base_dir, schema_path=schema_path
            )
        snaps: dict[str, Any] = {}
        if include_snapshots:
            for ev in rec.get("evidence") or []:
                if isinstance(ev, dict) and (ev.get("snapshot_ref") or ev.get("workpaper_ref")):
                    ev_id = str(ev["id"])
                    try:
                        snaps[ev_id] = _hydrate_single_snapshot(
                            rec, p, ev_id, max_snapshot_bytes=max_snapshot_bytes
                        )
                        snapshot_count += 1
                    except (FileNotFoundError, ValueError, OSError):
                        pass
        item_entry: dict[str, Any] = {"views": views}
        if include_snapshots:
            item_entry["snapshots"] = snaps
        records_bundle[key] = item_entry

    graph = (
        build_workspace_graph(base_dir, active_only=active_only)
        if target_path.is_dir()
        else {"nodes": [], "edges": [], "width": 860, "height": 380}
    )
    calibration = cti_assess.compute_calibration(base_dir) if target_path.is_dir() else {}

    boot_config = {
        "mode": "static",
        "read_only": True,
        "protected_dir": _is_protected_reference_dir(base_dir),
        "workspace_label": target_path.name or str(target_path),
        "include_snapshots": include_snapshots,
        "csrf_token": "",
    }
    static_bundle = {
        "workspace": {
            "items": l0_entries,
            "total_indexed": len(l0_entries),
            "match_count": len(l0_entries),
            "graph": graph,
            "calibration": calibration,
        },
        "records": records_bundle,
    }
    html = _render_spa_html(boot_config, static_bundle=static_bundle)
    if output_path is not None:
        cti_assess._atomic_write_text(output_path, html)
    stats = {
        "count": len(exported_files),
        "include_snapshots": include_snapshots,
        "snapshot_count": snapshot_count,
        "bytes": len(html.encode("utf-8")),
        "tlp_warning": tlp_warning,
        "output": str(output_path) if output_path else None,
    }
    return html, stats


def _compute_client_blast_hint(directory: Path, target: str) -> dict[str, Any]:
    return cti_assess.compute_blast_radius(directory, target, flag_needs_review=False)


def _make_handler(ctx: dict[str, Any]) -> type[http.server.BaseHTTPRequestHandler]:
    directory: Path = ctx["directory"]
    schema_path: Path = ctx["schema_path"]
    csrf_token: str = ctx["csrf_token"]
    write_lock: threading.Lock = ctx["write_lock"]
    read_only: bool = ctx["read_only"]
    protected_dir: bool = ctx["protected_dir"]

    class AshlarHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(
            self,
            status_code: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status_code: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status_code, raw, "application/json; charset=utf-8", extra_headers)

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header.")
            if length > MAX_POST_BYTES:
                raise _PayloadTooLargeError("Request body exceeds 2 MB limit.")
            raw = self.rfile.read(length) if length else b"{}"
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("Expected JSON object request body.")
            return obj

        def _require_csrf(self) -> bool:
            token = self.headers.get("X-Ashlar-Token") or ""
            if not secrets.compare_digest(token, csrf_token):
                self._send_json(403, {"error": "Invalid or missing X-Ashlar-Token CSRF header."})
                return False
            return True

        def _require_writable(self) -> bool:
            if read_only:
                hint = (
                    " (reference directory protected; pass --allow-writes to override)"
                    if protected_dir
                    else ""
                )
                self._send_json(403, {"error": f"Server is running in read-only mode{hint}."})
                return False
            return True

        def _parse_version_param(self, raw_val: str | None) -> int | None:
            if raw_val is None or raw_val == "":
                return None
            val = int(raw_val)
            if val < 1:
                raise ValueError("version query parameter must be >= 1.")
            return val

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            try:
                if path == "/" or path == "/index.html":
                    boot = {
                        "mode": "live",
                        "read_only": read_only,
                        "protected_dir": protected_dir,
                        "workspace_label": directory.name or str(directory),
                        "include_snapshots": True,
                        "csrf_token": csrf_token,
                    }
                    html = _render_spa_html(boot).encode("utf-8")
                    self._send_bytes(
                        200,
                        html,
                        "text/html; charset=utf-8",
                        {
                            "Content-Security-Policy": (
                                "default-src 'self'; script-src 'unsafe-inline'; "
                                "style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
                            )
                        },
                    )
                    return

                if path == "/api/workspace":
                    qry = cti_assess.query_index(directory, refresh=False, limit=1000)
                    qry["items"] = _enrich_l0_with_questions(qry.get("items") or [], directory)
                    graph = build_workspace_graph(directory)
                    cal = cti_assess.compute_calibration(directory)
                    self._send_json(
                        200,
                        {
                            **qry,
                            "graph": graph,
                            "calibration": cal,
                            "workspace_meta": {
                                "dir_name": directory.name or str(directory),
                                "read_only": read_only,
                                "protected_dir": protected_dir,
                            },
                        },
                    )
                    return

                if path == "/api/blast-radius":
                    target = (qs.get("target") or [""])[0].strip()
                    if not target:
                        self._send_json(400, {"error": "Missing required query parameter 'target'."})
                        return
                    res = cti_assess.compute_blast_radius(
                        directory, target, flag_needs_review=False, schema_path=schema_path
                    )
                    self._send_json(200, res)
                    return

                m_snap = re.fullmatch(r"/api/assessments/([^/]+)/snapshot/([^/]+)", path)
                if m_snap:
                    aid = urllib.parse.unquote(m_snap.group(1))
                    ev_id = urllib.parse.unquote(m_snap.group(2))
                    ver = self._parse_version_param((qs.get("version") or [None])[0])
                    allow_unver = ((qs.get("allow_unverified") or ["false"])[0]).lower() == "true"
                    p, rec = _find_assessment_file(directory, aid, ver)
                    snap = _hydrate_single_snapshot(rec, p, ev_id, allow_unverified=allow_unver)
                    self._send_json(200, snap)
                    return

                m_stix = re.fullmatch(r"/api/assessments/([^/]+)/stix", path)
                if m_stix:
                    aid = urllib.parse.unquote(m_stix.group(1))
                    ver = self._parse_version_param((qs.get("version") or [None])[0])
                    p, rec = _find_assessment_file(directory, aid, ver)
                    bundle = cti_assess.export_stix_bundle(p)
                    fname = f"{aid}-v{int(rec.get('version', 1))}.stix.json"
                    self._send_json(
                        200,
                        bundle,
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                    return

                m_asm = re.fullmatch(r"/api/assessments/([^/]+)", path)
                if m_asm:
                    aid = urllib.parse.unquote(m_asm.group(1))
                    ver = self._parse_version_param((qs.get("version") or [None])[0])
                    p, rec = _find_assessment_file(directory, aid, ver)
                    # Transparent by default so analysts can read, learn, and weigh in;
                    # opt into ?view=strict-blind or ?view=light-blind for unanchored review.
                    view = (qs.get("view") or ["full"])[0]
                    payload = build_ui_assessment_payload(
                        rec, p, view=view, base_dir=directory, schema_path=schema_path
                    )
                    self._send_json(200, payload)
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._require_csrf():
                return

            try:
                body = self._read_json_body()
            except _PayloadTooLargeError as exc:
                self._send_json(413, {"error": str(exc)})
                return
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return

            try:
                # Stateless ACH preview works even in read-only mode
                if path == "/api/ach/preview":
                    self._handle_ach_preview(body)
                    return

                if not self._require_writable():
                    return

                if path == "/api/blast-radius/flag":
                    target = str(body.get("target") or "").strip()
                    if not target:
                        self._send_json(400, {"error": "Missing required field 'target'."})
                        return
                    reviewer = str(body.get("reviewer") or "system:blast-radius").strip() or "system:blast-radius"
                    reason = body.get("reason")
                    with write_lock:
                        res = cti_assess.compute_blast_radius(
                            directory,
                            target,
                            flag_needs_review=True,
                            flagged_by=reviewer,
                            reason=str(reason).strip() if reason else None,
                            schema_path=schema_path,
                        )
                        if res.get("flagged_needs_review"):
                            _refresh_index(directory)
                    self._send_json(200, res)
                    return

                m_action = re.fullmatch(
                    r"/api/assessments/([^/]+)/(start-review|review|recalc-ach|supersede|resolve)",
                    path,
                )
                if not m_action:
                    self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})
                    return

                aid = urllib.parse.unquote(m_action.group(1))
                action = m_action.group(2)
                raw_ver = body.get("version")
                ver = int(raw_ver) if raw_ver is not None else None

                with write_lock:
                    p, rec = _find_assessment_file(directory, aid, ver)

                    if action == "start-review":
                        summary, errs, warns = cti_assess.start_review_record(
                            p,
                            reviewer=body.get("reviewer"),
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            schema_path=schema_path,
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                        code = 422 if errs else 200
                        self._send_json(code, {"summary": summary, "errors": errs, "warnings": warns})
                        return

                    if action == "review":
                        summary, errs, warns = cti_assess.review_record(
                            p,
                            decision=str(body.get("decision") or ""),
                            reviewer=str(body.get("reviewer") or ""),
                            rationale=str(body.get("rationale") or ""),
                            verified_evidence_refs=body.get("verified_evidence_refs"),
                            reviewed_assumption_ids=body.get("reviewed_assumption_ids"),
                            alternative_considered=body.get("alternative_considered"),
                            unanchored=bool(body.get("unanchored", False)),
                            blind_mode=body.get("blind_mode"),
                            phia=body.get("phia") or None,
                            confidence=body.get("confidence") or None,
                            confidence_rationale=body.get("confidence_rationale") or None,
                            claim_statement=body.get("claim_statement") or None,
                            claim_narrative=body.get("claim_narrative") or None,
                            cell_override_specs=body.get("cell_overrides") or None,
                            assumption_override_specs=body.get("assumption_overrides") or None,
                            clearance=body.get("clearance") or None,
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            schema_path=schema_path,
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                        code = 422 if errs else 200
                        self._send_json(code, {"summary": summary, "errors": errs, "warnings": warns})
                        return

                    if action == "recalc-ach":
                        res = cti_assess.recalc_ach_record(
                            p,
                            override_specs=body.get("overrides") or [],
                            reviewer=str(body.get("reviewer") or cti_assess.DEFAULT_OVERRIDE_REVIEWER),
                            reason=str(body.get("reason") or cti_assess.DEFAULT_OVERRIDE_REASON),
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            artifact_id=body.get("artifact_id") or None,
                            schema_path=schema_path,
                        )
                        if not body.get("dry_run", False):
                            _refresh_index(directory)
                        self._send_json(200, {"result": res, "errors": [], "warnings": []})
                        return

                    if action == "supersede":
                        old_ver = int(rec.get("version", 1))
                        new_ver = old_ver + 1
                        out_name = body.get("out_filename")
                        if out_name:
                            out_name_str = str(out_name).strip()
                            if not GRAPH_SAFE_OUT_FILENAME_RE.fullmatch(out_name_str):
                                self._send_json(
                                    400,
                                    {"error": "out_filename must be a simple .json filename without path separators."},
                                )
                                return
                        else:
                            base_stem = re.sub(r"-v\d+$", "", p.stem)
                            out_name_str = f"{base_stem}-v{new_ver}.json"
                        out_path = p.parent / out_name_str
                        summary, errs, warns = cti_assess.supersede_record(
                            p,
                            out_path=out_path,
                            reviewer=str(body.get("reviewer") or ""),
                            rationale=str(body.get("rationale") or ""),
                            keep_verified=bool(body.get("keep_verified", False)),
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            schema_path=schema_path,
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                        code = 422 if errs else 200
                        self._send_json(code, {"summary": summary, "errors": errs, "warnings": warns})
                        return

                    if action == "resolve":
                        summary, errs, warns = cti_assess.resolve_record(
                            p,
                            outcome=str(body.get("outcome") or ""),
                            note=str(body.get("note") or ""),
                            resolved_at=body.get("resolved_at") or None,
                            resolved_by=body.get("resolved_by") or None,
                            force=bool(body.get("force", False)),
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            schema_path=schema_path,
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                        code = 422 if errs else 200
                        self._send_json(code, {"summary": summary, "errors": errs, "warnings": warns})
                        return

            except FileNotFoundError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                msg = str(exc)
                status_code = 409 if "Optimistic lock failed" in msg else 400
                self._send_json(status_code, {"error": msg})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

        def _handle_ach_preview(self, body: dict[str, Any]) -> None:
            overrides = list(body.get("overrides") or [])
            if body.get("assessment_id"):
                aid = str(body["assessment_id"])
                ver = int(body["version"]) if body.get("version") is not None else None
                p, rec = _find_assessment_file(directory, aid, ver)
                ach_arts = [
                    a
                    for a in (rec.get("sat_artifacts") or [])
                    if isinstance(a, dict) and a.get("technique") == "ach"
                ]
                if not ach_arts:
                    self._send_json(404, {"error": f"No ACH artefact on '{aid}'."})
                    return
                art_id = body.get("artifact_id")
                ach = next((a for a in ach_arts if art_id and a.get("artifact_id") == art_id), ach_arts[0])
                hyps = copy.deepcopy(ach.get("hypotheses") or [])
                rows = _hydrate_ach_rows(ach, p)
            else:
                hyps = copy.deepcopy(body.get("hypotheses") or [])
                rows = copy.deepcopy(body.get("rows") or [])
            _, errs = cti_assess._apply_ach_overrides(
                hyps,
                rows,
                overrides,
                "preview",
                "preview",
                cti_assess.utc_now_iso(),
                strict_raise=False,
            )
            totals, leading = cti_assess.compute_ach_scores(hyps, rows)
            sensitivity = cti_assess.compute_ach_sensitivity(hyps, rows)
            self._send_json(
                200,
                {
                    "scores": totals,
                    "leading_hypothesis_id": leading,
                    "sensitivity": sensitivity,
                    "errors": errs,
                },
            )

    return AshlarHandler


class _PayloadTooLargeError(Exception):
    pass


def create_server(
    directory: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    read_only: bool = False,
    allow_writes: bool = False,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> tuple[http.server.ThreadingHTTPServer, dict[str, Any]]:
    """Create a configured ThreadingHTTPServer bound to host:port and return (server, context)."""
    dir_resolved = directory.resolve()
    if not dir_resolved.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: '{directory}'.")
    protected = _is_protected_reference_dir(dir_resolved)
    effective_ro = bool(read_only or (protected and not allow_writes))
    ctx: dict[str, Any] = {
        "directory": dir_resolved,
        "schema_path": schema_path.resolve(),
        "csrf_token": secrets.token_urlsafe(24),
        "write_lock": threading.Lock(),
        "read_only": effective_ro,
        "protected_dir": protected,
    }
    handler_cls = _make_handler(ctx)
    server = http.server.ThreadingHTTPServer((host, port), handler_cls)
    return server, ctx


def serve_workspace(
    directory: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    read_only: bool = False,
    allow_writes: bool = False,
    open_browser: bool = False,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> int:
    """Run the localhost Ashlar Web UI server until interrupted."""
    server, ctx = create_server(
        directory,
        host=host,
        port=port,
        read_only=read_only,
        allow_writes=allow_writes,
        schema_path=schema_path,
    )
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}/"
    mode_desc = "READ-ONLY" if ctx["read_only"] else "LIVE READ/WRITE"
    if ctx["protected_dir"] and ctx["read_only"]:
        mode_desc += " (reference suite auto-protected)"
    print(f"Ashlar Workbench listening at {url} [{mode_desc}] — dir: {ctx['directory']}", file=sys.stderr)
    print("Press Ctrl+C to stop.", file=sys.stderr)
    if open_browser:
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Ashlar Workbench.", file=sys.stderr)
    finally:
        server.server_close()
    return 0


_SPA_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Ashlar — Blind Review Workbench</title>
<style>
  :root {
    --bg: #f6f7f9;
    --card: #ffffff;
    --sidebar: #eef1f5;
    --fg: #181c24;
    --muted: #596375;
    --border: #d5dbe4;
    --primary: #1f5eff;
    --primary-fg: #ffffff;
    --secondary: #e8ecf2;
    --success: #16794f;
    --warning: #a85506;
    --warning-bg: #fff8ee;
    --error: #c02a2a;
    --error-bg: #fef2f2;
    --info-bg: #eff4ff;
    --chart-1: #0e7490;
    --chart-3: #7c3aed;
    --code-fg: #1e293b;
  }
  [data-theme="dark"] {
    --bg: #0f131a;
    --card: #161b24;
    --sidebar: #12161e;
    --fg: #e7ecf3;
    --muted: #93a0b4;
    --border: #2a3240;
    --primary: #528bff;
    --primary-fg: #0b1020;
    --secondary: #202735;
    --success: #34d399;
    --warning: #fbbf24;
    --warning-bg: #261f12;
    --error: #f87171;
    --error-bg: #2a1618;
    --info-bg: #152036;
    --chart-1: #22d3ee;
    --chart-3: #a78bfa;
    --code-fg: #cbd5e1;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: var(--bg); color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px; line-height: 1.5;
  }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .hidden { display: none !important; }
  button, select, input, textarea {
    font-family: inherit; font-size: 13px; color: var(--fg);
    background: var(--card); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 10px;
  }
  button { cursor: pointer; }
  button:hover:not(:disabled) { filter: brightness(0.95); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); font-weight: 600; }
  button.secondary { background: var(--secondary); }
  button.ghost { background: transparent; border-color: transparent; }
  button.ghost:hover:not(:disabled) { background: var(--secondary); filter: none; }
  button.warn { border-color: var(--warning); color: var(--warning); background: transparent; }
  input:focus, select:focus, textarea:focus { outline: 2px solid var(--primary); outline-offset: -1px; }
  textarea { resize: vertical; }
  .app { min-height: 100vh; display: flex; flex-direction: column; }

  /* Topbar */
  header.topbar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 10px 18px; background: var(--card); border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 40;
  }
  .row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .between { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
  .pill {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 999px; font-size: 12px;
    border: 1px solid var(--border); background: var(--secondary); color: var(--muted);
    white-space: nowrap;
  }
  .pill.ok { border-color: var(--success); color: var(--success); background: transparent; }
  .pill.warn { border-color: var(--warning); color: var(--warning); background: var(--warning-bg); }
  .pill.err { border-color: var(--error); color: var(--error); background: var(--error-bg); }
  .pill.pri { border-color: var(--primary); color: var(--primary); background: var(--info-bg); }

  /* More Menu */
  .menu-wrap { position: relative; }
  .menu-pop {
    position: absolute; right: 0; top: calc(100% + 6px);
    min-width: 240px; background: var(--card); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px; box-shadow: 0 12px 30px rgba(0,0,0,0.18); z-index: 60;
  }
  .menu-pop button {
    width: 100%; text-align: left; border: none; background: transparent;
    padding: 7px 10px; border-radius: 5px; display: block; font-size: 13px;
  }
  .menu-pop button:hover:not(:disabled) { background: var(--secondary); filter: none; }
  .menu-sep { height: 1px; background: var(--border); margin: 5px 4px; }
  .menu-label { font-size: 11px; color: var(--muted); padding: 4px 10px 2px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }

  /* Layout */
  .workspace { flex: 1; display: flex; min-height: 0; }
  aside.rail {
    width: 310px; flex-shrink: 0; background: var(--sidebar); border-right: 1px solid var(--border);
    display: flex; flex-direction: column; max-height: calc(100vh - 53px); position: sticky; top: 53px;
  }
  aside.rail.collapsed { display: none; }
  .rail-head { padding: 12px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; }
  .archive-list { flex: 1; overflow-y: auto; }
  .queue-item {
    width: 100%; text-align: left; border: none; border-bottom: 1px solid var(--border);
    border-radius: 0; background: transparent; padding: 12px 14px; display: block;
  }
  .queue-item:hover { background: var(--card); filter: none; }
  .queue-item.active { background: var(--card); border-left: 4px solid var(--primary); padding-left: 10px; }

  main.content {
    flex: 1; min-width: 0; width: 100%;
    max-width: 880px; margin: 0 auto;
    padding: 22px 24px 104px 24px;
  }
  main.content.wide { max-width: 1120px; }

  /* Focused Cards & Steps */
  .step-banner {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 18px;
    border: 1px solid var(--border); background: var(--info-bg);
  }
  .step-banner.warn { background: var(--warning-bg); border-color: var(--warning); }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 18px 20px; margin-bottom: 16px;
  }
  .card.accent { border-color: var(--primary); border-width: 1.5px; }
  .card.warn { border-color: var(--warning); background: var(--warning-bg); }
  .card.err { border-color: var(--error); background: var(--error-bg); }
  .step-kicker {
    font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
    color: var(--primary); margin-bottom: 4px;
  }
  .question-title { font-size: 18px; font-weight: 650; line-height: 1.38; margin: 0 0 8px 0; }
  .subbox { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }

  /* Evidence items (single clean list, no repeated tables) */
  .ev-item {
    display: flex; gap: 12px; align-items: flex-start;
    padding: 12px; border: 1px solid var(--border); border-radius: 8px;
    background: var(--bg); margin-bottom: 8px; transition: background 0.2s ease, border-color 0.2s ease;
  }
  .ev-item.checked { border-color: var(--primary); }
  .ev-item input[type="checkbox"] { width: 17px; height: 17px; margin-top: 2px; cursor: pointer; flex-shrink: 0; accent-color: var(--primary); }
  .ev-body { flex: 1; min-width: 0; }

  /* Drawers (<details>) */
  details.drawer {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    margin-bottom: 12px; overflow: hidden;
  }
  details.drawer > summary {
    padding: 12px 16px; cursor: pointer; list-style: none;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    font-weight: 600; font-size: 13px; user-select: none;
  }
  details.drawer > summary::-webkit-details-marker { display: none; }
  details.drawer > summary::before {
    content: "▸"; display: inline-block; margin-right: 8px; color: var(--muted); transition: transform 0.15s ease;
  }
  details.drawer[open] > summary::before { transform: rotate(90deg); }
  details.drawer > summary .sum-left { display: flex; align-items: center; gap: 6px; min-width: 0; }
  details.drawer[open] > summary { border-bottom: 1px solid var(--border); background: var(--bg); }
  .drawer-body { padding: 14px 16px; }

  /* Tables inside drawers */
  .tbl-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; white-space: nowrap; }

  /* Disposition pills */
  .disp-group { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0 12px; }
  .disp-btn {
    padding: 7px 14px; border-radius: 999px; font-weight: 600; font-size: 13px;
    background: var(--bg); border: 1.5px solid var(--border);
  }
  .disp-btn.active { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); }

  /* Citations & Claim */
  blockquote.claim {
    margin: 6px 0 10px; padding: 10px 14px; border-left: 4px solid var(--primary);
    background: var(--bg); font-size: 15px; font-weight: 600; border-radius: 0 6px 6px 0;
  }
  .cite-btn {
    padding: 0 5px; margin: 0 1px; font-size: 11px; border-radius: 4px;
    background: var(--secondary); color: var(--primary); border: 1px solid var(--border);
  }
  .field { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
  .field label { font-weight: 600; font-size: 12px; color: var(--muted); }
  .errbox { padding: 10px 12px; border: 1px solid var(--error); border-radius: 6px; background: var(--error-bg); color: var(--error); font-size: 13px; margin-top: 10px; white-space: pre-wrap; }
  .warnbox { padding: 10px 12px; border: 1px solid var(--warning); border-radius: 6px; background: var(--warning-bg); color: var(--warning); font-size: 12px; margin-top: 10px; }

  /* Option cards for Step 3 blind choice */
  .opt-list { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
  .opt-card {
    width: 100%; text-align: left; padding: 11px 14px;
    border: 1.5px solid var(--border); border-radius: 8px;
    background: var(--bg); display: flex; align-items: flex-start; gap: 10px;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .opt-card:hover { border-color: var(--primary); filter: none; }
  .opt-card.selected { border-color: var(--primary); background: var(--info-bg); }
  .opt-dot {
    width: 18px; height: 18px; border-radius: 999px; flex-shrink: 0; margin-top: 1px;
    border: 1.5px solid var(--muted); display: flex; align-items: center; justify-content: center;
    font-size: 11px; font-weight: 700; color: var(--primary-fg);
  }
  .opt-card.selected .opt-dot { border-color: var(--primary); background: var(--primary); }

  /* Sticky Bottom Action Bar */
  .sticky-bar {
    position: fixed; bottom: 0; left: 0; right: 0; z-index: 35;
    background: var(--card); border-top: 1px solid var(--border);
    padding: 10px 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    box-shadow: 0 -4px 18px rgba(0,0,0,0.06);
  }
  .chk-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; font-size: 12px; color: var(--muted); }
  .chk-item.done { color: var(--success); font-weight: 600; }

  /* Graph */
  .graph-wrap { overflow: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); padding: 8px; }
  svg text { font-size: 12px; }
  .node-g { cursor: pointer; }
  .node-g:hover rect { stroke-width: 2.3; }

  /* Modal & Toast */
  pre.codebox { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: var(--code-fg); }
  .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,0.58); z-index: 70; display: flex; align-items: center; justify-content: center; padding: 16px; }
  .modal { background: var(--card); border: 1px solid var(--border); border-radius: 10px; width: 100%; max-width: 780px; max-height: 86vh; display: flex; flex-direction: column; overflow: hidden; }
  .modal-head { padding: 12px 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .modal-body { padding: 16px; overflow-y: auto; background: var(--bg); flex: 1; }
  .toast { position: fixed; bottom: 68px; right: 18px; z-index: 80; max-width: 440px; padding: 10px 14px; border-radius: 8px; background: var(--card); border: 1.5px solid var(--primary); box-shadow: 0 8px 24px rgba(0,0,0,0.22); font-size: 13px; }
  .toast.err { border-color: var(--error); }

  @media (max-width: 860px) {
    .workspace { flex-direction: column; }
    aside.rail { width: 100%; max-height: 280px; position: static; border-right: none; border-bottom: 1px solid var(--border); }
    main.content { padding: 14px 12px 116px 12px; }
  }
</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="row" style="gap:10px; min-width:0;">
      <button id="btnQueue" class="secondary" onclick="toggleQueue()">Queue</button>
      <strong style="font-size:15px; letter-spacing:-0.01em;">Ashlar</strong>
      <span id="envBadge" class="pill"></span>
    </div>
    <div class="row" style="gap:6px;">
      <button id="tabWorkbench" class="primary" onclick="switchTab('workbench')">Review</button>
      <button id="tabGraph" class="secondary" onclick="switchTab('graph')">Graph</button>
      <button id="tabGuide" class="secondary" onclick="switchTab('guide')">Guide</button>
      <div class="menu-wrap">
        <button id="btnMore" class="secondary" onclick="toggleMoreMenu(event)" aria-haspopup="true">More &#8943;</button>
        <div id="moreMenu" class="menu-pop hidden"></div>
      </div>
    </div>
  </header>

  <div class="workspace">
    <aside id="queueRail" class="rail">
      <div class="rail-head">
        <input id="fSearch" type="text" placeholder="Search assessments&hellip;" oninput="renderArchive()" />
        <div class="row" style="gap:6px;">
          <select id="fStatus" onchange="renderArchive()" style="flex:1;">
            <option value="all">All statuses</option>
            <option value="unreviewed">Waiting for review</option>
            <option value="collection-gap">Needs more evidence</option>
            <option value="approved">Reviewed (approved)</option>
            <option value="needs-review">Needs re-check</option>
            <option value="superseded">Closed / superseded</option>
          </select>
          <button class="secondary small" onclick="document.getElementById('extraFilters').classList.toggle('hidden')">Filters</button>
        </div>
        <div id="extraFilters" class="hidden" style="display:flex; flex-direction:column; gap:6px; padding-top:4px;">
          <div class="row" style="gap:6px;">
            <select id="fTier" onchange="renderArchive()" style="flex:1;">
              <option value="all">All rigor levels</option>
              <option value="3">High stakes (Tier 3)</option>
              <option value="2">Standard (Tier 2)</option>
              <option value="1">Quick triage (Tier 1)</option>
            </select>
            <select id="fType" onchange="renderArchive()" style="flex:1;">
              <option value="all">All types</option>
            </select>
          </div>
          <div class="row muted small" style="gap:10px;">
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fFragile" onchange="renderArchive()" /> High-risk assumptions</label>
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fActive" onchange="renderArchive()" /> Active only</label>
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fOverdue" onchange="renderArchive()" /> Overdue</label>
          </div>
        </div>
      </div>
      <div id="archiveList" class="archive-list"></div>
    </aside>

    <main id="mainContent" class="content">
      <section id="viewWorkbench"><div class="card muted">Select an assessment from the queue to start reviewing.</div></section>
      <section id="viewGraph" class="hidden">
        <div class="card">
          <div class="between" style="margin-bottom:10px;">
            <div>
              <strong style="font-size:15px;">Assessment Connections &amp; Impact Map</strong>
              <div class="muted small">Click any assessment, assumption anchor (<span class="mono">#A#</span>), or source hub to see what depends on it.</div>
            </div>
            <div class="row">
              <input id="blastInput" type="text" class="mono" placeholder="ASM-2026-002#A3 or URI" style="width:210px;" />
              <button class="primary" onclick="runBlastFromInput()">Trace</button>
              <button class="secondary" onclick="clearBlast()">Reset</button>
            </div>
          </div>
          <div class="graph-wrap">
            <svg id="graphSvg" viewBox="0 0 880 400" style="width:100%; min-width:720px; height:auto; display:block;"></svg>
          </div>
          <div class="row muted small" style="margin-top:10px; gap:14px;">
            <span>&#9632; <span style="color:var(--warning);">waiting / needs re-check</span></span>
            <span>&#9632; <span style="color:var(--success);">approved</span></span>
            <span>&#9632; <span style="color:var(--error);">missing evidence / rejected</span></span>
            <span>&#9679; <span style="color:var(--chart-3);">shared assumption</span></span>
            <span>&#9679; <span style="color:var(--chart-1);">source publisher</span></span>
          </div>
        </div>
        <div id="blastPanel" class="card"></div>
      </section>
      <section id="viewGuide" class="hidden">
        <div class="between" style="margin-bottom:14px;">
          <div>
            <h1 style="font-size:20px; margin:0;">How Ashlar Blind Review Works</h1>
            <div class="muted small">A quick, plain-English guide to reviewing AI-drafted threat intelligence without anchoring bias.</div>
          </div>
          <button class="primary" onclick="switchTab('workbench')">← Back to Review</button>
        </div>

        <div class="card">
          <div class="step-kicker">Two ways to work in Ashlar</div>
          <p style="margin:6px 0 0;"><strong>Default (Read → Learn → Weigh In):</strong> Every assessment opens transparently with the AI's verdict, recommended action, reasoning, and sources up front—so you can learn from the analysis and agree or adjust in seconds.<br /><strong>Optional Guided Blind Review:</strong> On critical or contested calls (like key incident attribution), click <strong>Try Blind Review</strong> to hide the AI's answer first, form your own call, and compare side-by-side.</p>
        </div>

        <div class="grid2" style="margin-bottom:16px;">
          <div class="card" style="margin-bottom:0;">
            <div class="step-kicker">Default · Read, learn &amp; weigh in</div>
            <ol style="margin:8px 0 0 18px; padding:0; display:flex; flex-direction:column; gap:6px;">
              <li><strong>Scan the verdict &amp; action</strong> at the top of the page—you immediately know what the AI concluded and what to do.</li>
              <li><strong>See how it got there</strong> via the narrative, clickable source citations, scenarios/hypotheses, and key assumptions.</li>
              <li><strong>Weigh in from the bottom bar:</strong> click <em>Agree (Endorse)</em>, <em>Adjust (Amend)</em>, <em>Defer</em>, or <em>Reject</em>—only the fields needed for that rigor level appear.</li>
            </ol>
          </div>
          <div class="card" style="margin-bottom:0;">
            <div class="step-kicker">Optional · Guided Blind Review</div>
            <ol style="margin:8px 0 0 18px; padding:0; display:flex; flex-direction:column; gap:6px;">
              <li>Click <strong>Try Blind Review</strong> on any unreviewed draft to hide the AI's conclusion (path labels <em>A / B</em> randomize automatically).</li>
              <li>Spot-check at least 1 source, pick the specific <strong>hypothesis / scenario / path / halt</strong> that fits best, and rate how likely <em>that choice</em> is.</li>
              <li>Click <strong>Reveal AI Draft →</strong> to see an explicit <strong>Aligned / Partially aligned / Divergent</strong> comparison right above the recommended action.</li>
            </ol>
          </div>
        </div>

        <div class="card">
          <div class="step-kicker">Likelihood vs. Confidence (plain English)</div>
          <p style="margin:6px 0 10px;"><strong>Likelihood</strong> measures how probable <em>your chosen option</em> is (0–100%). <strong>Confidence</strong> measures how strong, corroborated, and independent the evidence is. For example, an event can be <em>Likely</em> with <em>Low confidence</em> if it comes from only one vendor report.</p>
          <div class="tbl-wrap"><table>
            <thead><tr><th>Term (UK PHIA)</th><th>Approx. range</th><th>Meaning</th></tr></thead>
            <tbody>
              <tr><td><strong>Remote chance</strong></td><td class="mono">&gt;0%–5%</td><td>Almost ruled out</td></tr>
              <tr><td><strong>Highly unlikely</strong></td><td class="mono">10%–20%</td><td>Very low chance</td></tr>
              <tr><td><strong>Unlikely</strong></td><td class="mono">25%–35%</td><td>Less probable than not</td></tr>
              <tr><td><strong>Realistic possibility</strong></td><td class="mono">40%–49%</td><td>Plausible, close to a toss-up</td></tr>
              <tr><td><strong>Likely</strong></td><td class="mono">55%–75%</td><td>Probable</td></tr>
              <tr><td><strong>Highly likely</strong></td><td class="mono">80%–90%</td><td>Strong chance</td></tr>
              <tr><td><strong>Almost certain</strong></td><td class="mono">95%–&lt;100%</td><td>Near certainty</td></tr>
            </tbody>
          </table></div>
        </div>

        <div class="grid2" style="margin-bottom:16px;">
          <div class="card" style="margin-bottom:0;">
            <div class="step-kicker">Hypothesis matrix codes (ACH)</div>
            <div class="tbl-wrap" style="margin-top:8px;"><table>
              <thead><tr><th>Code</th><th>Meaning</th><th>Penalty</th></tr></thead>
              <tbody>
                <tr><td class="mono"><strong>CC</strong></td><td>Strongly consistent</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>C</strong></td><td>Consistent</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>N</strong></td><td>Neutral / not diagnostic</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>I</strong></td><td>Inconsistent</td><td class="mono">1 × weight</td></tr>
                <tr><td class="mono"><strong>II</strong></td><td>Strongly inconsistent</td><td class="mono">2 × weight</td></tr>
              </tbody>
            </table></div>
            <div class="muted small" style="margin-top:8px;">Lower total penalty = fewer contradictions = better fit. Tied scores mean the evidence cannot separate those explanations yet.</div>
          </div>
          <div class="card" style="margin-bottom:0;">
            <div class="step-kicker">Graph &amp; Impact Map</div>
            <p style="margin:8px 0 8px;">Assessments can link to shared assumptions (<span class="mono">ASM-ID#A#</span>) and other records. Open the <strong>Graph</strong> tab and click any node or assumption to see which downstream assessments depend on it — and flag them for re-check if an upstream assumption breaks.</p>
            <p style="margin:0;" class="muted small">Need CLI commands, raw Markdown, STIX export, or to skip the blind step? They live under <strong>More &#8943;</strong> (top right) and the <strong>Advanced</strong> drawer in Step 2.</p>
          </div>
        </div>

        <div class="row" style="justify-content:flex-end;">
          <button class="primary" onclick="switchTab('workbench')">← Back to Review</button>
        </div>
      </section>
    </main>
  </div>

  <div id="stickyBar" class="sticky-bar hidden"></div>
</div>

<!-- Modal for Saved Source Copy / Markdown / Help -->
<div id="modalBg" class="modal-bg hidden" onclick="if(event.target===this) closeModal()">
  <div class="modal">
    <div class="modal-head">
      <div class="row" style="min-width:0;">
        <strong id="modalTitle" style="font-size:13px;"></strong>
        <span id="modalBadges" class="row"></span>
      </div>
      <div class="row">
        <button id="modalCopyBtn" class="secondary hidden">Copy</button>
        <button class="secondary" onclick="closeModal()">Close</button>
      </div>
    </div>
    <div class="modal-body">
      <div id="modalWarn" class="warnbox hidden" style="margin-top:0; margin-bottom:10px;"></div>
      <pre id="modalPre" class="codebox mono"></pre>
    </div>
  </div>
</div>

<div id="toast" class="toast hidden"></div>

<script>
window.__ASHLAR_BOOT__ = __ASHLAR_BOOT_JSON__;
</script>
__ASHLAR_STATIC_BUNDLE_TAG__
<script>
(function () {
  "use strict";

  const BOOT = window.__ASHLAR_BOOT__ || { mode: "static", read_only: true };
  const STATIC_BUNDLE = (() => {
    const el = document.getElementById("ashlar-static-bundle");
    if (!el) return null;
    try { return JSON.parse(el.textContent || "{}"); } catch (_) { return null; }
  })();

  const WEIGHT_MULT = { high: 3, medium: 2, low: 1, "zero-circular": 0 };
  const SCORE_PEN = { CC: 0, C: 0, N: 0, I: 1, II: 2 };
  const GATE_STATUSES = new Set(["ai-candidate", "in-review", "needs-review", "collection-gap"]);
  const INACTIVE_STATUSES = new Set(["superseded", "retracted", "rejected"]);

  const PHIA_PLAIN = {
    "remote-chance": "Remote chance (<5%)",
    "highly-unlikely": "Highly unlikely (10–20%)",
    "unlikely": "Unlikely (25–35%)",
    "realistic-possibility": "Realistic possibility (40–49%)",
    "likely": "Likely (55–75%)",
    "highly-likely": "Highly likely (80–90%)",
    "almost-certain": "Almost certain (95%+)"
  };
  const STATUS_PLAIN = {
    "ai-candidate": "Waiting for review",
    "in-review": "In review",
    "needs-review": "Needs re-check",
    "collection-gap": "Needs more evidence",
    "endorsed": "Endorsed",
    "amended": "Amended",
    "human-authored": "Analyst-written",
    "deferred": "Deferred",
    "rejected": "Rejected",
    "superseded": "Superseded",
    "retracted": "Retracted"
  };
  const TIER_PLAIN = { 1: "Quick triage", 2: "Standard", 3: "High stakes" };
  const ACH_LEGEND = "Score guide: CC = Strongly consistent · C = Consistent · N = Neutral · I = Inconsistent (1 pt penalty) · II = Strongly inconsistent (2 pt penalty). Lower total = better fit.";

  let workspace = { items: [], graph: { nodes: [], edges: [], width: 860, height: 380 }, calibration: {} };
  let activeKey = null;
  let activePayload = null;
  let activeBlast = null;
  let lastError = null;
  let currentTab = "workbench";
  let queueOpen = window.innerWidth > 980;
  const perKeyState = {};

  function safeThemeInit() {
    const saved = (() => { try { return localStorage.getItem("ashlar_theme"); } catch (_) { return null; } })();
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.setAttribute("data-theme", saved || (prefersDark ? "dark" : "light"));
  }
  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", cur);
    try { localStorage.setItem("ashlar_theme", cur); } catch (_) {}
    renderGraph();
  }
  function savedReviewer() {
    try { return localStorage.getItem("ashlar_reviewer") || "analyst:you"; } catch (_) { return "analyst:you"; }
  }
  function persistReviewer(val) {
    try { localStorage.setItem("ashlar_reviewer", val); } catch (_) {}
  }

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }
  function safeHref(url) {
    if (typeof url !== "string") return null;
    return /^https?:\/\//i.test(url.trim()) ? url.trim() : null;
  }
  function plainStatus(st) { return STATUS_PLAIN[st] || st || "Unknown"; }
  function plainPhia(id) { return PHIA_PLAIN[id] || id || "Not assigned"; }
  function plainConf(c) { return c ? (c[0].toUpperCase() + c.slice(1) + " confidence") : "No confidence assigned"; }
  function statusTone(st) {
    if (st === "endorsed" || st === "amended" || st === "human-authored") return "ok";
    if (st === "collection-gap" || st === "rejected" || st === "retracted") return "err";
    if (st === "superseded" || st === "deferred") return "";
    return "warn";
  }
  function statusColor(st) {
    if (st === "endorsed" || st === "amended" || st === "human-authored") return "var(--success)";
    if (st === "collection-gap" || st === "rejected" || st === "retracted") return "var(--error)";
    if (st === "superseded" || st === "deferred") return "var(--muted)";
    return "var(--warning)";
  }

  function toast(msg, isErr) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.className = "toast" + (isErr ? " err" : "");
    clearTimeout(window._ashlarToastTimer);
    window._ashlarToastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
  }

  function openModal(title, text, badges, warnMsg, copyText) {
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalBadges").innerHTML = (badges || [])
      .map(b => `<span class="pill ${esc(b.cls || "")}">${esc(b.text)}</span>`).join("");
    const wEl = document.getElementById("modalWarn");
    if (warnMsg) { wEl.textContent = warnMsg; wEl.classList.remove("hidden"); } else { wEl.classList.add("hidden"); }
    document.getElementById("modalPre").textContent = text || "";
    const cpBtn = document.getElementById("modalCopyBtn");
    if (copyText !== undefined && copyText !== null) {
      cpBtn.classList.remove("hidden");
      cpBtn.onclick = () => copyStr(copyText, "Copied to clipboard.");
    } else {
      cpBtn.classList.add("hidden");
    }
    document.getElementById("modalBg").classList.remove("hidden");
  }
  window.closeModal = function () { document.getElementById("modalBg").classList.add("hidden"); };

  function copyStr(s, okMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(s).then(() => toast(okMsg)).catch(() => toast("Clipboard unavailable — select and copy manually.", true));
    } else {
      toast("Clipboard unavailable — select and copy manually.", true);
    }
  }
  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 200);
  }

  async function apiGet(url) {
    const res = await fetch(url, { credentials: "same-origin" });
    const data = await res.json().catch(() => ({ error: "Invalid JSON response" }));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }
  async function apiPost(url, body) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Ashlar-Token": BOOT.csrf_token || "" },
      body: JSON.stringify(body || {})
    });
    const data = await res.json().catch(() => ({ error: "Invalid JSON response" }));
    return { ok: res.ok, status: res.status, data };
  }

  function keyOf(item) { return `${item.assessment_id}@v${item.version}`; }
  function getState(itemOrMeta) {
    const key = `${itemOrMeta.assessment_id}@v${itemOrMeta.version}`;
    if (perKeyState[key]) return perKeyState[key];
    // Transparent by default! Analysts opt into Blind Review when stakes warrant it.
    perKeyState[key] = {
      stage: 2,
      blindModeActive: false,
      revealedViaGate: false,
      view: "full",
      unanchored: false,
      blindMode: "none",
      weighInOpen: false,
      blindChoice: "",
      blindChoiceLabel: "",
      blindChoiceSkipLikelihood: false,
      blindPhia: "",
      blindConf: "",
      blindCall: "",
      altConsidered: "",
      showAllEvidence: false,
      verifiedEv: new Set(),
      reviewedKac: new Set(),
      openDrawers: new Set(),
      scratchScores: {},
      cellOverrides: {},
      achPreview: null,
      kacOverrides: {},
      decision: itemOrMeta.status === "collection-gap" ? "defer" : "endorse",
      reviewer: savedReviewer(),
      rationale: "",
      amendPhia: "",
      amendConf: "",
      amendClaimStmt: "",
      clearance: "",
      feedback: null
    };
    return perKeyState[key];
  }

  function updateHeader() {
    const eb = document.getElementById("envBadge");
    if (BOOT.mode === "static") {
      eb.textContent = "Offline Snapshot";
      eb.className = "pill pri";
    } else if (BOOT.read_only) {
      eb.textContent = "Read-only Demo";
      eb.className = "pill warn";
    } else {
      eb.textContent = "Live Workspace";
      eb.className = "pill ok";
    }
    const total = (workspace.items || []).length;
    document.getElementById("btnQueue").textContent = queueOpen ? `Hide Queue (${total})` : `Queue (${total})`;
    document.getElementById("queueRail").classList.toggle("collapsed", !queueOpen);
  }

  window.toggleQueue = function () {
    queueOpen = !queueOpen;
    updateHeader();
  };

  function closeMoreMenu() { document.getElementById("moreMenu").classList.add("hidden"); }
  window.toggleMoreMenu = function (ev) {
    ev.stopPropagation();
    const menu = document.getElementById("moreMenu");
    if (!menu.classList.contains("hidden")) { closeMoreMenu(); return; }
    const items = [];
    if (activePayload) {
      const meta = activePayload.meta;
      const st = getState(meta);
      items.push(`<div class="menu-label">Current Assessment</div>`);
      if (st.stage === 1 && !meta.is_terminal) {
        const altView = st.view === "strict-blind" ? "light-blind" : "strict-blind";
        const altLabel = altView === "light-blind" ? "Switch to Light Blind (shows AI scores)" : "Switch to Strict Blind (hides AI scores)";
        items.push(`<button onclick="menuAction('view','${altView}')">${esc(altLabel)}</button>`);
        items.push(`<button onclick="menuAction('skip')">Exit blind review (show AI draft)</button>`);
      } else {
        if (!meta.is_terminal && GATE_STATUSES.has(meta.status)) {
          items.push(`<button onclick="menuAction('startBlind')">Try Blind Review (hide AI call)</button>`);
        }
        items.push(`<button onclick="menuAction('view','full')">Full Audit View</button>`);
        items.push(`<button onclick="menuAction('view','consumer')">Stakeholder Brief View</button>`);
      }
      items.push(`<button onclick="menuAction('markdown')">View rendered Markdown</button>`);
      items.push(`<button onclick="menuAction('cli')">Copy equivalent CLI command</button>`);
      if (BOOT.mode === "live") {
        items.push(`<button onclick="menuAction('stix')">Export STIX 2.1 bundle</button>`);
      }
      items.push(`<div class="menu-sep"></div>`);
    }
    items.push(`<div class="menu-label">Workspace</div>`);
    if (BOOT.mode === "live") items.push(`<button onclick="menuAction('refresh')">Refresh workspace</button>`);
    items.push(`<button onclick="menuAction('guide')">How blind review works (Guide)</button>`);
    items.push(`<button onclick="menuAction('theme')">Toggle Light / Dark theme</button>`);
    menu.innerHTML = items.join("");
    menu.classList.remove("hidden");
  };
  document.addEventListener("click", closeMoreMenu);

  window.menuAction = async function (act, arg) {
    closeMoreMenu();
    if (act === "theme") toggleTheme();
    else if (act === "guide") window.switchTab("guide");
    else if (act === "startBlind") await window.startBlindReview();
    else if (act === "refresh") await refreshWorkspace();
    else if (act === "view" && activePayload) {
      const st = getState(activePayload.meta);
      st.view = arg;
      await loadAssessment(activePayload.meta.assessment_id, activePayload.meta.version, false);
    } else if (act === "skip") await window.skipBlindGate();
    else if (act === "markdown") window.showMarkdownModal();
    else if (act === "cli") window.copyCli();
    else if (act === "stix") window.downloadStix();
  };

  function populateClaimTypeFilter() {
    const sel = document.getElementById("fType");
    const cur = sel.value;
    const types = Array.from(new Set((workspace.items || []).map(i => i.claim_type).filter(Boolean))).sort();
    sel.innerHTML = `<option value="all">All types</option>` +
      types.map(t => `<option value="${esc(t)}">${esc(t.replace(/-/g, " "))}</option>`).join("");
    if (types.includes(cur)) sel.value = cur;
  }

  window.switchTab = function (tab) {
    currentTab = tab;
    const wb = document.getElementById("viewWorkbench");
    const gr = document.getElementById("viewGraph");
    const gd = document.getElementById("viewGuide");
    const mc = document.getElementById("mainContent");
    const bWb = document.getElementById("tabWorkbench");
    const bGr = document.getElementById("tabGraph");
    const bGd = document.getElementById("tabGuide");
    wb.classList.add("hidden"); gr.classList.add("hidden"); gd.classList.add("hidden");
    bWb.className = "secondary"; bGr.className = "secondary"; bGd.className = "secondary";
    if (tab === "graph") {
      gr.classList.remove("hidden"); mc.classList.add("wide"); bGr.className = "primary";
      document.getElementById("stickyBar").classList.add("hidden");
      renderGraph(); renderBlastPanel();
    } else if (tab === "guide") {
      gd.classList.remove("hidden"); mc.classList.remove("wide"); bGd.className = "primary";
      document.getElementById("stickyBar").classList.add("hidden");
      window.scrollTo({ top: 0, behavior: "instant" });
    } else {
      wb.classList.remove("hidden"); mc.classList.remove("wide"); bWb.className = "primary";
      updateStickyBar();
    }
  };

  window.refreshWorkspace = async function () {
    if (BOOT.mode === "static") return;
    try {
      workspace = await apiGet("/api/workspace");
      updateHeader();
      populateClaimTypeFilter();
      renderArchive();
      if (activeKey) {
        const [aid, vStr] = activeKey.split("@v");
        await loadAssessment(aid, Number(vStr), false);
      }
      if (currentTab === "graph") renderGraph();
      toast("Workspace refreshed.");
    } catch (err) {
      toast(`Refresh failed: ${err.message}`, true);
    }
  };

  window.renderArchive = function () {
    const q = (document.getElementById("fSearch").value || "").toLowerCase().trim();
    const sf = document.getElementById("fStatus").value;
    const tf = document.getElementById("fTier").value;
    const ctf = document.getElementById("fType").value;
    const fragOnly = document.getElementById("fFragile").checked;
    const activeOnly = document.getElementById("fActive").checked;
    const overdueOnly = document.getElementById("fOverdue").checked;
    const nowMs = Date.now();

    const list = (workspace.items || []).filter(i => {
      if (activeOnly && INACTIVE_STATUSES.has(i.status)) return false;
      if (sf === "unreviewed" && !["ai-candidate", "in-review"].includes(i.status)) return false;
      if (sf === "collection-gap" && i.status !== "collection-gap") return false;
      if (sf === "approved" && !["endorsed", "amended", "human-authored"].includes(i.status)) return false;
      if (sf === "needs-review" && i.status !== "needs-review") return false;
      if (sf === "superseded" && !["superseded", "retracted", "rejected", "deferred"].includes(i.status)) return false;
      if (tf !== "all" && String(i.tier || "") !== tf) return false;
      if (ctf !== "all" && i.claim_type !== ctf) return false;
      if (fragOnly && !(i.fragile_assumptions && i.fragile_assumptions.length)) return false;
      if (overdueOnly) {
        if (!i.review_by || INACTIVE_STATUSES.has(i.status) || ["endorsed", "amended"].includes(i.status)) return false;
        const rb = Date.parse(i.review_by);
        if (isNaN(rb) || rb >= nowMs) return false;
      }
      if (q) {
        const hay = [i.assessment_id, i.title, i.question, i.claim_statement, i.claim_type, i.status].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const el = document.getElementById("archiveList");
    if (!list.length) {
      el.innerHTML = `<div class="muted small" style="padding:14px;">No matching assessments.</div>`;
      return;
    }
    el.innerHTML = list.map(i => {
      const k = keyOf(i);
      const st = getState(i);
      const isAct = k === activeKey;
      const rawLabel = i.title || i.claim_statement || i.question || i.assessment_id;
      const label = rawLabel.length > 92 ? rawLabel.slice(0, 89) + "…" : rawLabel;
      const singleSrc = (i.tier >= 2 && i.unique_source_count <= 1 && !INACTIVE_STATUSES.has(i.status))
        ? `<span class="pill warn" style="font-size:11px;">1 source</span>` : "";
      const phiaBit = i.phia ? `<span>${esc(plainPhia(i.phia).split(" (")[0])}</span>` : `<span>Halted</span>`;
      return `<button class="queue-item ${isAct ? "active" : ""}" onclick="selectAssessment('${esc(i.assessment_id)}', ${Number(i.version)})">
        <div class="between" style="gap:4px;">
          <span class="mono small" style="font-weight:600;">${esc(i.assessment_id)}${Number(i.version) > 1 ? ` v${Number(i.version)}` : ""}</span>
          <span class="pill ${statusTone(i.status)}" style="font-size:11px;">${esc(plainStatus(i.status))}</span>
        </div>
        <div style="margin-top:5px; font-weight:500; font-size:13px; line-height:1.35;">${esc(label)}</div>
        <div class="between muted small" style="margin-top:6px; gap:6px;">
          <span>${esc(TIER_PLAIN[i.tier] || "Standard")} · ${phiaBit}</span>
          ${singleSrc}
        </div>
      </button>`;
    }).join("");
  };

  window.selectAssessment = async function (aid, ver) {
    switchTab("workbench");
    await loadAssessment(aid, ver, true);
    window.scrollTo({ top: 0, behavior: "instant" });
  };

  async function loadAssessment(aid, ver, resetViewIfNew) {
    const k = `${aid}@v${ver}`;
    activeKey = k;
    const item = (workspace.items || []).find(i => keyOf(i) === k) || { assessment_id: aid, version: ver, status: "ai-candidate", tier: 2 };
    const st = getState(item);
    lastError = null;
    try {
      if (BOOT.mode === "static") {
        const entry = STATIC_BUNDLE && STATIC_BUNDLE.records && STATIC_BUNDLE.records[k];
        if (!entry || !entry.views || !entry.views[st.view]) throw new Error(`Record ${k} not found in snapshot.`);
        activePayload = entry.views[st.view];
      } else {
        activePayload = await apiGet(`/api/assessments/${encodeURIComponent(aid)}?version=${ver}&view=${encodeURIComponent(st.view)}`);
      }
      if (resetViewIfNew && activePayload && activePayload.meta) {
        if (st.stage === 1 && st.view !== "strict-blind" && st.view !== "light-blind") {
          st.view = activePayload.meta.default_blind_view;
        }
      }
    } catch (err) {
      lastError = err.message;
      activePayload = null;
    }
    renderArchive();
    renderWorkbench();
  }

  function formatSourceSummary(meta, evCount) {
    const u = Number(meta.unique_source_count || 0);
    const bd = meta.source_breakdown || {};
    const parts = [];
    Object.entries(bd.groups || {}).forEach(([g, c]) => parts.push(`${c} item${c === 1 ? "" : "s"} from ${g}`));
    if (bd.ungrouped_count > 0) parts.push(`${bd.ungrouped_count} other item${bd.ungrouped_count === 1 ? "" : "s"}`);
    if (bd.baseline_context_count > 0) parts.push(`${bd.baseline_context_count} background context`);
    const detail = parts.length ? ` (${parts.join(" + ")})` : ` (from ${evCount} item${evCount === 1 ? "" : "s"})`;
    const derivedNote = bd.derived_count > 0 ? ` · ${bd.derived_count} repost/derived excluded from count` : "";
    return `<strong>${u} independent source${u === 1 ? "" : "s"}</strong><span class="muted">${esc(detail + derivedNote)}</span>`;
  }

  function computeAchLocal(hyps, rows, overridesMap, useBlankBase) {
    const totals = {};
    const scoredCounts = {};
    hyps.forEach(h => { totals[h.id] = 0; scoredCounts[h.id] = 0; });
    rows.forEach(r => {
      const w = WEIGHT_MULT[r.weight] ?? 1;
      const baseScores = useBlankBase ? {} : (r._effective_scores || r.scores || {});
      hyps.forEach(h => {
        const ck = `${r.evidence_ref}:${h.id}`;
        const sc = overridesMap[ck] || baseScores[h.id];
        if (sc) {
          scoredCounts[h.id] += 1;
          totals[h.id] += w * (SCORE_PEN[sc] ?? 0);
        }
      });
    });
    const ranked = hyps.map((h, i) => ({ id: h.id, i, score: totals[h.id] }))
      .sort((a, b) => a.score - b.score || a.i - b.i);
    if (!ranked.length) return { totals, scoredCounts, margin: 0, tied: [], closeCall: false, leading: null };
    const minS = ranked[0].score;
    const tied = ranked.filter(x => x.score === minS).map(x => x.id);
    const margin = ranked.length > 1 ? ranked[1].score - minS : 0;
    return { totals, scoredCounts, margin, tied, closeCall: margin <= 2, leading: tied[0], runnerUp: ranked[1] ? ranked[1].id : null };
  }

  function plainAchSummary(hyps, calc) {
    if (!hyps.length) return "";
    const labelOf = id => {
      const h = hyps.find(x => x.id === id);
      return h ? `${id} (${h.label})` : id;
    };
    const tied = calc.tied || [];
    const others = hyps.filter(h => !tied.includes(h.id))
      .map(h => `${h.id}: ${calc.totals[h.id]} pts`);
    const otherTxt = others.length ? ` · Alternatives: ${others.join(", ")}` : "";
    if (tied.length > 1) {
      return `Tied best fit: ${tied.map(labelOf).join(" and ")} at ${calc.totals[tied[0]]} penalty pts (close call)${otherTxt}.`;
    }
    const lead = tied[0];
    const cc = calc.closeCall ? " — close call" : "";
    return `Best fit: ${labelOf(lead)} (${calc.totals[lead]} pts, margin ${calc.margin}${cc})${otherTxt}.`;
  }

  function formatNarrativeWithCitations(text, validIds) {
    if (!text) return "";
    const parts = String(text).split(/(\[[A-Za-z0-9_,\s-]+\])/g);
    return parts.map(part => {
      if (part.startsWith("[") && part.endsWith("]")) {
        const inner = part.slice(1, -1);
        const toks = inner.split(",").map(t => t.trim()).filter(Boolean);
        if (toks.length && toks.every(t => validIds.has(t))) {
          return "[" + toks.map(t => `<button class="cite-btn mono" onclick="jumpToEvidence('${esc(t)}')">${esc(t)}</button>`).join(", ") + "]";
        }
      }
      return esc(part);
    }).join("");
  }

  window.jumpToEvidence = function (evId) {
    const drw = document.getElementById("drawer-evidence");
    if (drw) drw.open = true;
    const st = activePayload ? getState(activePayload.meta) : null;
    if (st) st.openDrawers.add("drawer-evidence");
    setTimeout(() => {
      const row = document.getElementById(`ev-item-${evId}`);
      if (row) {
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        row.style.background = "var(--info-bg)";
        setTimeout(() => { row.style.background = ""; }, 1600);
      }
    }, 40);
  };

  function drawerHtml(id, title, rightBadge, bodyHtml, defaultOpen) {
    const st = activePayload ? getState(activePayload.meta) : null;
    const isOpen = st && st.openDrawers.has(id) ? true : Boolean(defaultOpen && (!st || !st.openDrawers.has(`closed:${id}`)));
    return `<details class="drawer" id="${esc(id)}" ${isOpen ? "open" : ""} ontoggle="trackDrawer('${esc(id)}', this.open)">
      <summary><span class="sum-left">${esc(title)}</span>${rightBadge || ""}</summary>
      <div class="drawer-body">${bodyHtml}</div>
    </details>`;
  }
  window.trackDrawer = function (id, isOpen) {
    if (!activePayload) return;
    const st = getState(activePayload.meta);
    if (isOpen) { st.openDrawers.add(id); st.openDrawers.delete(`closed:${id}`); }
    else { st.openDrawers.delete(id); st.openDrawers.add(`closed:${id}`); }
  };

  function renderEvidenceItems(evList, st, isBlind, limitCount) {
    const showSlice = limitCount && !st.showAllEvidence && evList.length > limitCount;
    const visible = showSlice ? evList.slice(0, limitCount) : evList;
    let html = visible.map(ev => {
      const sg = ev.source_grading || {};
      const tags = [];
      if (ev.observation_kind === "baseline-context") tags.push(`<span class="pill">background context</span>`);
      if (sg.derived_from && sg.derived_from.length) tags.push(`<span class="pill warn">repost of ${esc(sg.derived_from.join(", "))}</span>`);
      if (sg.deception_risk && sg.deception_risk !== "low") tags.push(`<span class="pill warn">deception risk: ${esc(sg.deception_risk)}</span>`);
      if (ev.tlp) tags.push(`<span class="pill">${esc(ev.tlp)}</span>`);
      const gradeLabel = [sg.simple_grade, sg.admiralty_grade && sg.admiralty_grade.code].filter(Boolean).join(" · ");
      const grpLabel = ev.source_group ? `${ev.source_group}` : "";
      const href = safeHref(ev.source_ref);
      const checked = st.verifiedEv.has(ev.id) || (!isBlind && ev.verified_by_human);
      const hasL2 = Boolean(ev.snapshot_ref || ev.workpaper_ref);
      return `<div class="ev-item ${checked ? "checked" : ""}" id="ev-item-${esc(ev.id)}">
        <input type="checkbox" ${checked ? "checked" : ""} aria-label="Mark ${esc(ev.id)} verified" onchange="toggleEv('${esc(ev.id)}', this)" />
        <div class="ev-body">
          <div class="between" style="gap:6px;">
            <div class="row" style="gap:6px;">
              <strong class="mono">${esc(ev.id)}</strong>
              ${grpLabel ? `<span class="small muted">${esc(grpLabel)}</span>` : ""}
              ${gradeLabel ? `<span class="pill">${esc(gradeLabel)}</span>` : ""}
              ${tags.join("")}
            </div>
            <div class="row" style="gap:6px;">
              ${hasL2 ? `<button class="secondary small" onclick="openSnapshot('${esc(ev.id)}')">Open saved copy</button>` : ""}
              ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="small" style="color:var(--primary); text-decoration:none;">Source &#8599;</a>` : ""}
            </div>
          </div>
          <div style="margin-top:5px;">${esc(ev.summary || "")}</div>
          ${!href && ev.source_ref ? `<div class="muted mono small" style="margin-top:3px; word-break:break-all;">${esc(ev.source_ref)}</div>` : ""}
        </div>
      </div>`;
    }).join("");
    if (showSlice) {
      html += `<button class="secondary" style="width:100%;" onclick="expandAllEvidence()">Show all ${evList.length} evidence items (${evList.length - visible.length} more)</button>`;
    }
    return html;
  }

  function renderSatDrawer(art, meta, st, isBlind, isStrict, isConsumer, forceDefaultOpen) {
    const tech = art.technique;
    if (tech === "quality-of-info") {
      const gapCount = (art.corroboration_gaps || []).length;
      const circCount = (art.circularity_flags || []).length;
      const decepCount = (art.deception_flags || []).length;
      const badgeBits = [];
      if (gapCount) badgeBits.push(`${gapCount} gap${gapCount === 1 ? "" : "s"}`);
      if (circCount) badgeBits.push(`${circCount} circular`);
      if (!isStrict && art.overall_quality) badgeBits.push(`quality: ${art.overall_quality}`);
      let body = "";
      if (circCount) {
        body += `<div class="warnbox" style="margin-top:0; margin-bottom:10px;"><strong>Circular reporting detected:</strong><ul style="margin:4px 0 0 18px; padding:0;">` +
          art.circularity_flags.map(cf => `<li><span class="mono">${esc(cf.evidence_ref)}</span> repeats <span class="mono">${esc(cf.derived_from_ref)}</span>: ${esc(cf.note)}</li>`).join("") + `</ul></div>`;
      }
      if (gapCount) {
        body += `<strong>Corroboration gaps</strong><ul style="margin:4px 0 10px 18px; padding:0;">` +
          art.corroboration_gaps.map(g => `<li>${esc(g)}</li>`).join("") + `</ul>`;
      }
      if (decepCount) {
        body += `<strong>Deception cautions</strong><ul style="margin:4px 0 10px 18px; padding:0;">` +
          art.deception_flags.map(g => `<li>${esc(g)}</li>`).join("") + `</ul>`;
      }
      if (!body) body = `<div class="muted">No circularity, corroboration gaps, or deception cautions recorded.</div>`;
      return drawerHtml("drawer-qoi", "Source quality notes & corroboration gaps", `<span class="pill">${esc(badgeBits.join(" · ") || "clean")}</span>`, body, forceDefaultOpen);
    }

    if (tech === "ach") {
      const hyps = art.hypotheses || [];
      const rows = art._matrix_rows || [];
      const calc = isStrict
        ? computeAchLocal(hyps, rows, st.scratchScores, true)
        : (st.achPreview || computeAchLocal(hyps, rows, st.cellOverrides, false));
      const ovCount = Object.keys(st.cellOverrides).length;
      const title = isStrict
        ? `Optional: Score hypotheses yourself (${hyps.length} × ${rows.length} scratchpad)`
        : `Hypothesis matrix & cell overrides (${hyps.length} × ${rows.length})`;
      const badge = ovCount
        ? `<span class="pill pri">${ovCount} override${ovCount === 1 ? "" : "s"}</span>`
        : `<span class="pill">ACH</span>`;
      let body = `<div class="muted small" style="margin-bottom:10px;">${esc(ACH_LEGEND)}</div>`;
      if (isBlind && !isStrict) {
        body += `<div class="warnbox" style="margin-top:0; margin-bottom:10px;">Note: Light Blind shows the AI's cell scores and reasoning notes, which may hint at the AI's preferred hypothesis. Switch to Strict Blind under <em>More</em> for unanchored scoring.</div>`;
      }
      if (!isBlind && art.diagnostic_summary) {
        body += `<div class="subbox small" style="margin-bottom:10px;">${esc(plainAchSummary(hyps, calc))}</div>`;
      }
      body += `<div class="grid3" style="margin-bottom:12px;">` + hyps.map(hyp => {
        const hasScored = !isStrict || (calc.scoredCounts && calc.scoredCounts[hyp.id] > 0);
        const val = isStrict ? (hasScored ? calc.totals[hyp.id] : "—") : (isBlind ? "?" : calc.totals[hyp.id]);
        const isLead = !isBlind && (calc.tied || []).includes(hyp.id);
        return `<div class="subbox" style="${isLead ? "border-color:var(--primary);" : ""}">
          <div class="between"><strong class="mono">${esc(hyp.id)}</strong><strong class="mono" style="font-size:15px;">${esc(val)}</strong></div>
          <div class="small" style="margin-top:3px;">${esc(hyp.label)}</div>
          ${isLead ? `<div class="small" style="color:var(--primary); font-weight:600; margin-top:3px;">${(calc.tied || []).length > 1 ? "Tied best fit" : "Best fit"}</div>` : ""}
        </div>`;
      }).join("") + `</div>`;
      if (rows.length) {
        body += `<div class="tbl-wrap"><table><thead><tr><th>Ev</th><th>Weight</th>` +
          hyps.map(h => `<th class="mono" style="text-align:center;">${esc(h.id)}</th>`).join("") +
          `<th>${isStrict ? "Your notes" : "Reasoning"}</th></tr></thead><tbody>`;
        rows.forEach(r => {
          const isZero = r.weight === "zero-circular";
          body += `<tr><td class="mono"><strong>${esc(r.evidence_ref)}</strong></td><td class="muted">${esc(r.weight)}</td>`;
          hyps.forEach(h => {
            const ck = `${r.evidence_ref}:${h.id}`;
            if (isStrict) {
              const sv = st.scratchScores[ck] || "";
              body += `<td style="text-align:center;"><select ${isZero ? "disabled" : ""} onchange="setScratchCell('${esc(ck)}', this.value)" class="mono">
                <option value="" ${sv === "" ? "selected" : ""}>—</option>
                ${["CC", "C", "N", "I", "II"].map(o => `<option value="${o}" ${sv === o ? "selected" : ""}>${o}</option>`).join("")}
              </select></td>`;
            } else {
              const origAi = (r.scores || {})[h.id] || "N";
              const effBase = (r._effective_scores || r.scores || {})[h.id] || origAi;
              const cur = st.cellOverrides[ck] || effBase;
              const staged = Boolean(st.cellOverrides[ck]);
              body += `<td style="text-align:center;"><select ${isBlind || isZero || meta.is_terminal ? "disabled" : ""} onchange="setAchOverride('${esc(ck)}', '${esc(effBase)}', this.value)" class="mono" style="${staged ? "border-color:var(--primary); color:var(--primary); font-weight:700;" : ""}">
                ${["CC", "C", "N", "I", "II"].map(o => `<option value="${o}" ${cur === o ? "selected" : ""}>${o}</option>`).join("")}
              </select>${!isBlind && cur !== origAi ? `<div class="muted mono" style="font-size:10px;">AI: ${esc(origAi)}</div>` : ""}</td>`;
            }
          });
          body += `<td class="muted">${isStrict ? "<em>Hidden until Step 2</em>" : esc(r.ai_reasoning || "")}</td></tr>`;
        });
        body += `</tbody></table></div>`;
      }
      if (!isStrict && ovCount) {
        body += `<div class="between small" style="margin-top:10px;"><span style="color:var(--primary); font-weight:600;">${ovCount} cell override${ovCount === 1 ? "" : "s"} staged — disposition set to Amend.</span><button class="secondary small" onclick="resetAchOverrides()">Reset overrides</button></div>`;
      }
      return drawerHtml("drawer-ach", title, badge, body, forceDefaultOpen);
    }

    if (tech === "cluster-diamond") {
      const hdr = isBlind ? "Cluster comparison (Diamond model)" : `Cluster comparison: ${art.relationship_hypothesis || ""}`;
      const body = `<div class="muted small" style="margin-bottom:8px;">Subject: <span class="mono">${esc(art.subject_ref)}</span> vs <span class="mono">${esc((art.compared_against || []).join(", ") || "—")}</span></div>` +
        `<div class="grid2">` + ["adversary", "capability", "infrastructure", "victim"].map(vn => {
          const vo = (art.vertices || {})[vn] || {};
          return `<div class="subbox"><div class="between"><strong>${esc(vn[0].toUpperCase() + vn.slice(1))}</strong><span class="pill">${isStrict ? "hidden" : esc(vo.alignment || "—")}</span></div><div class="small muted" style="margin-top:4px;">${esc(vo.note || "")}</div></div>`;
        }).join("") + `</div>`;
      return drawerHtml("drawer-diamond", hdr, "", body, forceDefaultOpen);
    }

    if (tech === "chronology") {
      const body = `<div class="tbl-wrap"><table><thead><tr><th>When</th><th>Reported</th><th>Event</th></tr></thead><tbody>` +
        (art.events || []).map(ev => {
          const et = ev.event_time_end ? `${ev.event_time} → ${ev.event_time_end}` : (ev.event_time || "unknown");
          return `<tr><td class="mono">${esc(et)}</td><td class="mono muted">${esc(ev.reported_at || "—")}</td><td>${esc(ev.event || "")}${ev.lag_note ? `<div class="muted small">Reporting lag: ${esc(ev.lag_note)}</div>` : ""}</td></tr>`;
        }).join("") + `</tbody></table></div>`;
      return drawerHtml("drawer-chron", `Timeline (${(art.events || []).length} events)`, "", body, forceDefaultOpen);
    }

    if (tech === "deception-check") {
      const mom = art.mom || {};
      const dims = [
        ["Motive", mom.motive || {}], ["Opportunity", mom.opportunity || {}], ["Means", mom.means || {}],
        ["Past practices", art.pop || {}], ["Source manipulability", art.moses || {}], ["Evidence check", art.eve || {}]
      ];
      const hdr = isBlind ? "Deception & staging check" : `Deception & staging check (${art.overall_deception_likelihood || ""})`;
      const body = `<div class="grid2">` + dims.map(([l, d]) =>
        `<div class="subbox"><div class="between"><strong>${esc(l)}</strong><span class="pill">${isStrict ? "hidden" : esc(d.rating || "—")}</span></div><div class="small muted" style="margin-top:4px;">${esc(d.note || "")}</div></div>`
      ).join("") + `</div>`;
      return drawerHtml("drawer-decep", hdr, "", body, forceDefaultOpen);
    }

    if (tech === "scenario-foresight") {
      let body = art.drivers && art.drivers.length ? `<div class="muted small" style="margin-bottom:8px;"><strong>Key drivers:</strong> ${esc(art.drivers.join("; "))}</div>` : "";
      if (isBlind) body += `<div class="muted small" style="margin-bottom:8px;"><em>Labels hidden and order randomized until Step 2.</em></div>`;
      body += `<div class="grid3">` + (art.scenarios || []).map(sc =>
        `<div class="subbox"><div class="between"><strong class="mono">${esc(sc.id)}</strong>${(!isBlind && sc.framing) ? `<span class="pill">${esc(sc.framing)}</span>` : ""}</div><div style="font-weight:600; margin:4px 0;">${esc(sc.label)}</div><div class="small muted">${esc(sc.implications || "")}</div></div>`
      ).join("") + `</div>`;
      return drawerHtml("drawer-scenarios", `Future scenarios (${(art.scenarios || []).length})`, "", body, forceDefaultOpen);
    }

    if (tech === "devils-advocacy") {
      if (art._blind_hidden) return "";
      const body = `<p style="margin:0 0 10px;">${esc(art.counter_narrative || "")}</p>` +
        ((art.key_weaknesses && art.key_weaknesses.length) ? `<strong>Main weaknesses</strong><ul style="margin:4px 0 10px 18px; padding:0;">${art.key_weaknesses.map(w => `<li>${esc(w)}</li>`).join("")}</ul>` : "") +
        `<div class="subbox small"><strong>What would change the call:</strong> ${esc(art.flip_condition || "")}</div>`;
      return drawerHtml("drawer-da", `Counter-argument against ${art.target_hypothesis_id || "lead"}`, `<span class="pill">Devil's advocacy</span>`, body, forceDefaultOpen);
    }

    if (tech === "indicators-signposts") {
      const spList = art.signposts || [];
      const body = (isBlind ? `<div class="muted small" style="margin-bottom:8px;"><em>Direction hidden in Step 1 so it doesn't tip the AI's call.</em></div>` : "") +
        spList.map(sp => `<div class="subbox" style="margin-bottom:6px;">
          <strong class="mono">${esc(sp.id)}</strong>
          ${!isBlind && sp.direction ? `<span class="pill" style="margin:0 5px;">${esc(sp.direction)}${sp.target_hypothesis_id ? ` → ${esc(sp.target_hypothesis_id)}` : ""}</span>` : ""}
          ${!isBlind && sp.status ? `<span class="pill pri" style="margin-right:5px;">${esc(sp.status)}</span>` : ""}
          <span>${esc(sp.observable || "")}</span>
        </div>`).join("");
      return drawerHtml("drawer-signposts", `What to watch next (${spList.length} signpost${spList.length === 1 ? "" : "s"})`, "", body, forceDefaultOpen);
    }
    return "";
  }

  function renderKacSection(art, meta, st, isBlind, isStrict) {
    if (isStrict) return ""; // Hidden in strict blind; surfaced directly in Step 2!
    const assumps = art.assumptions || [];
    if (!assumps.length) return "";
    const hasHigh = assumps.some(a => a.fragility === "high");
    const checkedCount = assumps.filter(a => st.reviewedKac.has(a.id)).length;
    const reqNote = (!isBlind && meta.verification_profile === "strict" && hasHigh)
      ? `<div class="muted small" style="margin-bottom:10px;">High-risk assumptions must be checked before you can endorse this high-stakes assessment.</div>` : "";
    const body = reqNote + assumps.map(a => {
      const isHigh = a.fragility === "high";
      const checked = st.reviewedKac.has(a.id);
      const curSt = st.kacOverrides[a.id] || a.status || "unverified";
      return `<div class="ev-item ${checked ? "checked" : ""}" style="${isHigh && !checked ? "border-color:var(--warning);" : ""}">
        <input type="checkbox" ${checked ? "checked" : ""} onchange="toggleKac('${esc(a.id)}', this)" />
        <div class="ev-body">
          <div class="between" style="gap:6px;">
            <div class="row" style="gap:6px;">
              <strong class="mono">${esc(a.id)}</strong>
              <span class="pill ${isHigh ? "warn" : ""}">${esc(isHigh ? "High risk" : a.fragility + " risk")}</span>
            </div>
            <div class="row" style="gap:6px;">
              <button class="ghost small" onclick="jumpBlast('${esc(meta.assessment_id)}#${esc(a.id)}')">Impact map</button>
              ${!isBlind && !meta.is_terminal ? `<select class="small" onchange="setKacOverride('${esc(a.id)}', '${esc(a.status)}', this.value)">
                ${meta.assumption_statuses.map(sv => `<option value="${esc(sv)}" ${curSt === sv ? "selected" : ""}>${esc(sv)}</option>`).join("")}
              </select>` : ""}
            </div>
          </div>
          <div style="margin-top:4px;">${esc(a.statement)}</div>
          ${!isBlind && a.impact_if_wrong ? `<div class="muted small" style="margin-top:4px;"><em>If wrong:</em> ${esc(a.impact_if_wrong)}</div>` : ""}
        </div>
      </div>`;
    }).join("");
    const badge = `<span class="pill ${hasHigh && checkedCount < assumps.filter(a => a.fragility === "high").length ? "warn" : ""}">${checkedCount}/${assumps.length} checked</span>`;
    return drawerHtml("drawer-kac", "Key assumptions to confirm", badge, body, hasHigh && !isBlind);
  }

  function getBlindOptions(rec, meta) {
    const sats = rec.sat_artifacts || [];
    const dc = rec.decision_context || {};
    const blindPaths = Array.isArray(dc.blind_paths) ? dc.blind_paths : [];

    if (meta.status === "collection-gap") {
      const opts = [
        {
          id: "halt",
          title: "Confirm halt — missing decisive evidence",
          desc: "Keep this assessment paused until the collection gaps above are closed.",
          skipLikelihood: true
        }
      ];
      blindPaths.forEach((bp, i) => {
        opts.push({
          id: `path-${i}`,
          title: `Override halt: ${bp.label}`,
          desc: bp.text || ""
        });
      });
      return {
        kind: "collection-gap",
        prompt: "Is there enough evidence to make a call, or should this stay halted?",
        options: opts
      };
    }

    const achArt = sats.find(a => a.technique === "ach" && Array.isArray(a.hypotheses) && a.hypotheses.length);
    if (achArt) {
      const opts = achArt.hypotheses.map(h => ({
        id: h.id,
        title: `${h.id}: ${h.label}`,
        desc: h.is_null_or_alternative ? "Baseline / alternative explanation" : ""
      }));
      opts.push({
        id: "tied",
        title: "Tied / evidence cannot separate top explanations",
        desc: "Available evidence fits more than one option equally well."
      });
      return {
        kind: "ach",
        prompt: "Which explanation best fits the evidence you checked?",
        options: opts
      };
    }

    const scArt = sats.find(a => a.technique === "scenario-foresight" && Array.isArray(a.scenarios) && a.scenarios.length);
    if (scArt) {
      return {
        kind: "scenario",
        prompt: "Which future scenario looks most likely as your baseline?",
        options: scArt.scenarios.map(sc => ({
          id: sc.id,
          title: `${sc.id}: ${sc.label}`,
          desc: sc.implications || sc.preconditions || ""
        }))
      };
    }

    if (blindPaths.length >= 2) {
      return {
        kind: "paths",
        prompt: "Which decision path does the evidence support?",
        options: blindPaths.map((bp, i) => ({
          id: `path-${i}`,
          title: bp.label,
          desc: bp.text || ""
        }))
      };
    }

    return {
      kind: "free",
      prompt: "Write your 1-sentence answer based on the evidence you checked:",
      options: []
    };
  }

  function buildCliCommand(meta, st) {
    const parts = [`python scripts/cti_assess.py review "${meta.path}"`, `--decision ${st.decision}`, `--reviewer ${st.reviewer || "analyst:you"}`];
    const blindNoteParts = [];
    if (st.blindChoiceLabel) blindNoteParts.push(st.blindChoiceLabel);
    if (!st.blindChoiceSkipLikelihood && st.blindPhia) blindNoteParts.push(st.blindPhia);
    if (!st.blindChoiceSkipLikelihood && st.blindConf) blindNoteParts.push(`${st.blindConf} conf`);
    if (st.blindCall) blindNoteParts.push(st.blindCall);
    const blindSummary = blindNoteParts.join(", ");
    const ratRaw = blindSummary && st.rationale
      ? `Blind call: ${blindSummary} | ${st.rationale}`
      : (st.rationale || blindSummary || "Reviewed evidence and assumptions.");
    parts.push(`--rationale "${ratRaw.replace(/"/g, "'")}"`);
    if (st.decision === "endorse" || st.decision === "amend") {
      parts.push(`--verified-evidence ${Array.from(st.verifiedEv).join(",") || "E1"}`);
      if (st.reviewedKac.size) parts.push(`--reviewed-assumptions ${Array.from(st.reviewedKac).join(",")}`);
      if (st.altConsidered) parts.push(`--alternative-considered "${st.altConsidered.replace(/"/g, "'")}"`);
      if (st.unanchored) parts.push(`--unanchored --blind-mode ${st.blindMode}`);
    }
    if (st.clearance) parts.push(`--clearance ${st.clearance}`);
    if (st.decision === "amend") {
      if (st.amendPhia) parts.push(`--phia ${st.amendPhia}`);
      if (st.amendConf) parts.push(`--confidence ${st.amendConf}`);
      if (st.amendClaimStmt) parts.push(`--claim-statement "${st.amendClaimStmt.replace(/"/g, "'")}"`);
      Object.entries(st.cellOverrides).forEach(([k, v]) => parts.push(`--cell-override ${k}=${v}`));
      Object.entries(st.kacOverrides).forEach(([k, v]) => parts.push(`--assumption-override ${k}=${v}`));
    }
    return parts.join(" ");
  }

  function computeBlindAgreement(rec, meta, st) {
    const j = rec.judgment || {};
    const aiJ = j.ai_judgment || j.effective_judgment || {};
    const sats = rec.sat_artifacts || [];
    const aiPhia = aiJ.estimative_probability || null;
    const aiConf = aiJ.analytic_confidence || null;

    let aiSummaryLabel = "";
    let optionMatch = null; // true | false | null (unknown)

    if (meta.status === "collection-gap") {
      aiSummaryLabel = "Halted — missing decisive evidence";
      optionMatch = st.blindChoice === "halt";
    } else {
      const achArt = sats.find(a => a.technique === "ach");
      const scArt = sats.find(a => a.technique === "scenario-foresight");
      if (achArt && Array.isArray(achArt.hypotheses)) {
        const tied = (achArt.sensitivity && Array.isArray(achArt.sensitivity.tied_leading_hypothesis_ids) && achArt.sensitivity.tied_leading_hypothesis_ids.length > 1)
          ? achArt.sensitivity.tied_leading_hypothesis_ids : null;
        if (tied) {
          aiSummaryLabel = `Tied: ${tied.join(" & ")}`;
          optionMatch = (st.blindChoice === "tied" || tied.includes(st.blindChoice));
        } else {
          const leadH = achArt.hypotheses.find(h => h.id === achArt.leading_hypothesis_id);
          aiSummaryLabel = leadH ? `${leadH.id}: ${leadH.label}` : (achArt.leading_hypothesis_id || "");
          optionMatch = Boolean(achArt.leading_hypothesis_id && st.blindChoice === achArt.leading_hypothesis_id);
        }
      } else if (scArt && Array.isArray(scArt.scenarios)) {
        const baseSc = scArt.scenarios.find(s => s.framing === "baseline") || scArt.scenarios[0];
        if (baseSc) {
          aiSummaryLabel = `Baseline — ${baseSc.id}: ${baseSc.label}`;
          optionMatch = st.blindChoice === baseSc.id;
        }
      }
    }

    const phiaSame = !st.blindChoiceSkipLikelihood && aiPhia && st.blindPhia && (aiPhia === st.blindPhia);
    let badge = "Comparison ready";
    let tone = "pri";
    let detail = "Compare your independent call against the AI conclusion and choose how to proceed.";

    if (optionMatch === true && (st.blindChoiceSkipLikelihood || phiaSame || !aiPhia)) {
      badge = "Aligned";
      tone = "ok";
      detail = "You and the AI reached the same main call.";
    } else if (optionMatch === true) {
      badge = "Partially aligned";
      tone = "warn";
      detail = `Same pick, different likelihood (you: ${plainPhia(st.blindPhia)}; AI: ${plainPhia(aiPhia)}).`;
    } else if (optionMatch === false) {
      badge = "Divergent";
      tone = "warn";
      detail = "You picked a different option than the AI — review the evidence and reasoning below before deciding.";
    } else if (aiPhia && st.blindPhia) {
      if (aiPhia === st.blindPhia) {
        badge = "Aligned on likelihood";
        tone = "ok";
        detail = `Both rated ${plainPhia(aiPhia)}. Compare your chosen path against the AI's recommended action below.`;
      } else {
        badge = "Different likelihood";
        tone = "warn";
        detail = `You rated ${plainPhia(st.blindPhia)}; AI rated ${plainPhia(aiPhia)}.`;
      }
    }

    return { badge, tone, detail, aiSummaryLabel, aiPhia, aiConf };
  }

  function updateStickyBar() {
    const bar = document.getElementById("stickyBar");
    if (currentTab !== "workbench" || !activePayload) { bar.classList.add("hidden"); return; }
    const meta = activePayload.meta;
    const rec = activePayload.record;
    const st = getState(meta);
    if (meta.is_terminal) { bar.classList.add("hidden"); return; }

    if (st.stage === 1) {
      const needAlt = meta.verification_profile === "strict";
      const optsInfo = getBlindOptions(rec, meta);
      const okEv = st.verifiedEv.size >= 1;
      const hasOptionList = optsInfo.options.length > 0;
      const okChoice = hasOptionList ? Boolean(st.blindChoice) : Boolean(st.blindCall.trim());
      const okRate = st.blindChoiceSkipLikelihood || (Boolean(st.blindPhia) && Boolean(st.blindConf));
      const altLen = st.altConsidered.trim().length;
      const okAlt = !needAlt || altLen >= 10;
      const ready = okEv && okChoice && okRate && okAlt;
      bar.innerHTML = `<div class="chk-row">
        <span class="chk-item ${okEv ? "done" : ""}">${okEv ? "✓" : "○"} 1+ source (${st.verifiedEv.size})</span>
        <span class="chk-item ${okChoice ? "done" : ""}">${okChoice ? "✓" : "○"} ${hasOptionList ? "Option picked" : "Your answer"}</span>
        <span class="chk-item ${okRate ? "done" : ""}">${okRate ? "✓" : "○"} ${st.blindChoiceSkipLikelihood ? "Halt confirmed" : "Likelihood & conf"}</span>
        ${needAlt ? `<span class="chk-item ${okAlt ? "done" : ""}">${okAlt ? "✓" : "○"} Alternative (${altLen}/10+)</span>` : ""}
      </div>
      <button class="primary" ${ready ? "" : "disabled"} title="${ready ? "Unlock the AI draft and compare side-by-side" : "Complete the checklist items on the left first"}" onclick="completeStage1()">Reveal AI Draft →</button>`;
      bar.classList.remove("hidden");
      return;
    }

    // Transparent mode calm "Weigh In" bar
    const isStatic = BOOT.mode === "static";
    const ro = BOOT.read_only;
    if (!st.weighInOpen) {
      const leftHint = (ro && !isStatic)
        ? `<span class="muted small">Read-only demo · switch to <span class="mono">assessments/</span> to save reviews</span>`
        : `<span class="muted small">Weigh in on this assessment:</span>`;
      const isGap = meta.status === "collection-gap";
      const blindBtn = GATE_STATUSES.has(meta.status) && !st.revealedViaGate
        ? `<button class="ghost small" onclick="startBlindReview()">Try Blind Review</button>` : "";
      bar.innerHTML = `<div class="row" style="gap:10px;">${leftHint}${blindBtn}</div>
        <div class="row" style="gap:8px;">
          ${!isGap ? `<button class="primary" onclick="openWeighIn('endorse')">Agree (Endorse)</button>` : ""}
          <button class="${isGap ? "primary" : "secondary"}" onclick="openWeighIn('amend')">Adjust (Amend)</button>
          <button class="secondary" onclick="openWeighIn('defer')">Park (Defer)</button>
        </div>`;
      bar.classList.remove("hidden");
      return;
    }

    // Weigh-in drawer open — show readiness + Save button
    const kacArt = (rec.sat_artifacts || []).find(a => a.technique === "kac");
    const highKacs = kacArt ? (kacArt.assumptions || []).filter(a => a.fragility === "high") : [];
    const missingHigh = (st.decision === "endorse" && meta.verification_profile === "strict")
      ? highKacs.filter(a => !st.reviewedKac.has(a.id)) : [];
    const needsEv = st.decision === "endorse" || st.decision === "amend";
    const okEv = !needsEv || st.verifiedEv.size >= 1;
    const okRat = Boolean(st.rationale.trim());
    const okKac = missingHigh.length === 0;
    const needAlt = needsEv && meta.verification_profile === "strict";
    const okAlt = !needAlt || st.altConsidered.trim().length >= 10;

    let statusHtml = `<div class="chk-row">`;
    if (ro && !isStatic) {
      statusHtml += `<span style="color:var(--warning); font-weight:600;">Read-only demo — edits not saved to disk.</span>`;
    } else {
      if (needsEv) statusHtml += `<span class="chk-item ${okEv ? "done" : ""}">${okEv ? "✓" : "○"} 1+ source (${st.verifiedEv.size})</span>`;
      if (highKacs.length && st.decision === "endorse" && meta.verification_profile === "strict") {
        statusHtml += `<span class="chk-item ${okKac ? "done" : ""}">${okKac ? "✓" : "○"} High-risk assumptions (${highKacs.length - missingHigh.length}/${highKacs.length})</span>`;
      }
      if (needAlt) statusHtml += `<span class="chk-item ${okAlt ? "done" : ""}">${okAlt ? "✓" : "○"} Alternative (10+ chars)</span>`;
      statusHtml += `<span class="chk-item ${okRat ? "done" : ""}">${okRat ? "✓" : "○"} Rationale</span>`;
    }
    statusHtml += `</div>`;

    const actionHtml = isStatic
      ? `<div class="row"><button class="ghost small" onclick="closeWeighIn()">Collapse</button><button class="secondary" onclick="copyCli()">Copy CLI</button><button class="primary" onclick="downloadStaticUpdatedJson()">Download Draft Preview</button></div>`
      : `<div class="row"><button class="ghost small" onclick="closeWeighIn()">Collapse</button><button class="primary" ${ro ? "disabled" : ""} onclick="submitLiveReview()">Save (${esc(st.decision[0].toUpperCase() + st.decision.slice(1))})</button></div>`;
    bar.innerHTML = statusHtml + actionHtml;
    bar.classList.remove("hidden");
  }

  window.renderWorkbench = function () {
    const root = document.getElementById("viewWorkbench");
    if (lastError) {
      root.innerHTML = `<div class="card err"><strong>Could not load assessment</strong><div class="small" style="margin-top:4px;">${esc(lastError)}</div></div>`;
      updateStickyBar();
      return;
    }
    if (!activePayload) {
      root.innerHTML = `<div class="card muted">Select an assessment from the queue to begin.</div>`;
      updateStickyBar();
      return;
    }

    const rec = activePayload.record;
    const meta = activePayload.meta;
    const st = getState(meta);
    const isBlind = st.view === "strict-blind" || st.view === "light-blind";
    const isStrict = st.view === "strict-blind";
    const isConsumer = st.view === "consumer";
    const claim = rec.claim || {};
    const evList = rec.evidence || [];
    const validEvIds = new Set(evList.map(e => e.id).filter(Boolean));
    const dc = rec.decision_context || {};
    const sats = rec.sat_artifacts || [];

    // Header strip (clean & quiet)
    let html = `<div class="between" style="margin-bottom:12px;">
      <div class="row" style="gap:8px;">
        <span class="mono" style="font-size:15px; font-weight:700;">${esc(meta.assessment_id)}</span>
        <span class="pill ${statusTone(meta.status)}">${esc(plainStatus(meta.status))}</span>
        <span class="pill">${esc(TIER_PLAIN[meta.tier] || "Standard")}</span>
      </div>
      <span class="muted small">${esc((claim.type || "").replace(/-/g, " "))}</span>
    </div>`;

    if (st.stage === 1 && !meta.is_terminal) {
      html += `<div class="step-banner">
        <span><strong>Step 1 of 2: Form your own view.</strong> Pick your own answer from the evidence before seeing the AI's conclusion. <button class="ghost small" style="color:var(--primary); padding:0 4px; text-decoration:underline;" onclick="switchTab('guide')">How this works</button></span>
        <span class="muted small">${isStrict ? "Strict blind" : "Light blind"}</span>
      </div>`;

      // STEP 1: The Question & Why It Matters
      html += `<div class="card">
        <div class="step-kicker">1. The Question</div>
        <h1 class="question-title">${esc(claim.question || claim.title || meta.assessment_id)}</h1>
        <div class="muted small">
          ${claim.scope ? `<span>${esc(claim.scope)}</span>` : ""}
          ${claim.timeframe ? `<span> · ${esc(claim.timeframe)}</span>` : ""}
          ${(dc.consumers && dc.consumers.length) ? `<span> · For: ${esc(dc.consumers.join(", "))}</span>` : ""}
        </div>`;
      if (dc.decision_at_stake) {
        html += `<div style="margin-top:14px;">
          <div class="small" style="font-weight:600; margin-bottom:6px;">Why this matters: ${esc(dc.decision_at_stake)}</div>`;
        if (dc.blind_paths && dc.blind_paths.length) {
          html += `<div class="grid2">` + dc.blind_paths.map(bp =>
            `<div class="subbox small"><strong>${esc(bp.label)}</strong><div style="margin-top:3px;">${esc(bp.text)}</div></div>`
          ).join("") + `</div><div class="muted small" style="margin-top:6px;"><em>Path order A/B is randomized until Step 2 so you can't guess which matches the AI.</em></div>`;
        }
        html += `</div>`;
      }
      if (dc.interim_posture) {
        html += `<div class="warnbox"><strong>Recommended safe action right now:</strong> ${esc(dc.interim_posture)}</div>`;
      }
      if (rec.collection_gaps && rec.collection_gaps.length) {
        html += `<div class="subbox" style="margin-top:12px; border-color:var(--error);">
          <strong style="color:var(--error);" class="small">Missing evidence (${rec.collection_gaps.length} gap${rec.collection_gaps.length === 1 ? "" : "s"} halted this assessment)</strong>
          <ul style="margin:6px 0 0 18px; padding:0;" class="small">${rec.collection_gaps.map(g => `<li><strong class="mono">${esc(g.id)}</strong> (${esc(g.priority)}): ${esc(g.gap)}</li>`).join("")}</ul>
        </div>`;
      }
      html += `</div>`;

      // STEP 2: Spot-check Evidence (single list, expandable)
      html += `<div class="card">
        <div class="between" style="margin-bottom:8px;">
          <div>
            <div class="step-kicker">2. Spot-Check Evidence</div>
            <div class="small">${formatSourceSummary(meta, evList.length)}</div>
          </div>
          <span class="pill ${st.verifiedEv.size >= 1 ? "ok" : ""}" id="evCountPill">${st.verifiedEv.size} of ${evList.length} checked</span>
        </div>
        <div class="muted small" style="margin-bottom:10px;">Check off at least one item you inspected (click <em>Open saved copy</em> or <em>Source</em> to verify).</div>
        ${renderEvidenceItems(evList, st, true, 4)}
      </div>`;

      // Optional deep-dive drawers (collapsed by default)
      const qoiArt = sats.find(a => a.technique === "quality-of-info");
      if (qoiArt) html += renderSatDrawer(qoiArt, meta, st, true, isStrict, false, false);
      sats.filter(a => a.technique !== "quality-of-info" && a.technique !== "kac")
        .forEach(a => { html += renderSatDrawer(a, meta, st, true, isStrict, false, false); });
      const kacArt = sats.find(a => a.technique === "kac");
      if (kacArt && !isStrict) html += renderKacSection(kacArt, meta, st, true, false);
      if (kacArt && isStrict && kacArt._strict_hidden_count) {
        html += `<div class="muted small" style="padding:2px 4px 12px;"><em>${kacArt._strict_hidden_count} key assumption${kacArt._strict_hidden_count === 1 ? "" : "s"} hidden until Step 2 so they don't reveal the AI's leading explanation.</em></div>`;
      }

      // STEP 3: Your Independent Call (Choice FIRST, then rate THAT choice)
      const needAlt = meta.verification_profile === "strict";
      const altLen = st.altConsidered.trim().length;
      const optsInfo = getBlindOptions(rec, meta);
      const rateTargetText = st.blindChoiceLabel
        ? `Rating likelihood for: "${st.blindChoiceLabel}"`
        : (optsInfo.options.length ? "Pick an option above so it's clear what you're rating." : "Rate how likely your 1-sentence answer above is.");
      const confHints = {
        low: "Low — thin or single-source",
        moderate: "Moderate — credible with gaps",
        high: "High — strong, corroborated"
      };
      html += `<div class="card accent">
        <div class="step-kicker">3. Your Independent Call</div>
        <div style="font-weight:600; margin-top:4px;">${esc(optsInfo.prompt)}</div>`;

      if (optsInfo.options.length) {
        html += `<div class="opt-list">` + optsInfo.options.map(opt => {
          const sel = st.blindChoice === opt.id;
          return `<button type="button" class="opt-card ${sel ? "selected" : ""}" onclick="selectBlindChoice('${esc(opt.id)}')">
            <span class="opt-dot">${sel ? "✓" : ""}</span>
            <span style="min-width:0;">
              <strong style="display:block; font-size:13px;">${esc(opt.title)}</strong>
              ${opt.desc ? `<span class="muted small" style="display:block; margin-top:2px;">${esc(opt.desc)}</span>` : ""}
            </span>
          </button>`;
        }).join("") + `</div>`;
      } else {
        html += `<div class="field" style="margin-top:8px;">
          <input type="text" value="${esc(st.blindCall)}" oninput="setFieldLive('blindCall', this.value)" placeholder="Write your best answer based on the evidence above" />
        </div>`;
      }

      if (st.blindChoiceSkipLikelihood) {
        html += `<div class="subbox small muted" style="margin-top:12px;">No likelihood or confidence needed when confirming a missing-evidence halt.</div>`;
      } else {
        html += `<div class="subbox" style="margin-top:12px;">
          <div class="muted small" id="rateTargetCaption" style="margin-bottom:8px;">${esc(rateTargetText)}</div>
          <div class="grid2">
            <div class="field">
              <label>How likely is your chosen option? *</label>
              <select onchange="setFieldLive('blindPhia', this.value)">
                <option value="" ${st.blindPhia === "" ? "selected" : ""}>Select likelihood…</option>
                ${meta.phia_options.map(p => `<option value="${esc(p.id)}" ${st.blindPhia === p.id ? "selected" : ""}>${esc(plainPhia(p.id))}</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label>How confident are you in the evidence? *</label>
              <select onchange="setFieldLive('blindConf', this.value)">
                <option value="" ${st.blindConf === "" ? "selected" : ""}>Select confidence…</option>
                ${meta.confidence_options.map(c => `<option value="${esc(c)}" ${st.blindConf === c ? "selected" : ""}>${esc(confHints[c] || c)}</option>`).join("")}
              </select>
            </div>
          </div>
        </div>`;
      }

      if (optsInfo.options.length) {
        html += `<div class="field" style="margin-top:10px;">
          <label>Quick note (optional)</label>
          <input type="text" value="${esc(st.blindCall)}" oninput="setFieldLive('blindCall', this.value)" placeholder="Optional note explaining why you picked that option" />
        </div>`;
      }

      html += `<div class="field" style="margin-top:10px;">
          <div class="between"><label>Main alternative you weighed ${needAlt ? "*" : "(optional)"}</label><span id="altCounter" class="muted small mono">${altLen} / ${needAlt ? "10 min · " : ""}300 max</span></div>
          <textarea rows="2" maxlength="300" oninput="setFieldLive('altConsidered', this.value)" placeholder="Briefly note the strongest competing option you considered">${esc(st.altConsidered)}</textarea>
        </div>
      </div>`;

    } else {
      // TRANSPARENT "READ -> LEARN -> WEIGH IN" VIEW (default for all tiers!)
      const j = rec.judgment || {};
      const aiJ = j.ai_judgment || null;
      const effJ = j.effective_judgment || {};
      const cal = j.calibration || {};
      const isGap = meta.status === "collection-gap";
      const achArt = sats.find(a => a.technique === "ach");
      const scArt = sats.find(a => a.technique === "scenario-foresight");
      const daArt = sats.find(a => a.technique === "devils-advocacy" && !a._blind_hidden);

      // Post-blind-review explicit comparison card (if analyst opted into Blind Review)
      if (st.revealedViaGate && !isConsumer) {
        const cmp = computeBlindAgreement(rec, meta, st);
        const myRating = st.blindChoiceSkipLikelihood
          ? "Confirmed halt"
          : [st.blindPhia ? plainPhia(st.blindPhia) : "", st.blindConf ? `${st.blindConf[0].toUpperCase() + st.blindConf.slice(1)} confidence` : ""].filter(Boolean).join(" · ");
        const aiRating = isGap
          ? "Halted — no likelihood assigned"
          : [cmp.aiPhia ? plainPhia(cmp.aiPhia) : "", cmp.aiConf ? `${cmp.aiConf[0].toUpperCase() + cmp.aiConf.slice(1)} confidence` : ""].filter(Boolean).join(" · ");
        html += `<div class="card accent">
          <div class="between" style="margin-bottom:8px;">
            <div class="row" style="gap:8px;">
              <span class="step-kicker" style="margin:0;">Blind Review Result</span>
              <span class="pill ${cmp.tone}">${esc(cmp.badge)}</span>
            </div>
            <button class="ghost small" onclick="startBlindReview()">Re-open blind view</button>
          </div>
          <div style="margin-bottom:10px;">${esc(cmp.detail)}</div>
          <div class="grid2" style="margin-bottom:10px;">
            <div class="subbox small">
              <div class="muted" style="font-weight:600; margin-bottom:3px;">Your blind call</div>
              ${st.blindChoiceLabel ? `<div style="font-weight:600;">${esc(st.blindChoiceLabel)}</div>` : ""}
              <div class="muted">${esc(myRating || "Note recorded")}</div>
              ${st.blindCall ? `<div style="margin-top:4px;">${esc(st.blindCall)}</div>` : ""}
            </div>
            <div class="subbox small" style="border-color:var(--primary);">
              <div style="color:var(--primary); font-weight:600; margin-bottom:3px;">AI draft conclusion</div>
              ${cmp.aiSummaryLabel ? `<div style="font-weight:600;">${esc(cmp.aiSummaryLabel)}</div>` : ""}
              <div class="muted">${esc(aiRating)}</div>
            </div>
          </div>
          <div class="row" style="gap:8px;">
            ${!isGap ? `<button class="primary small" onclick="openWeighIn('endorse')">Agree with AI → Endorse</button>` : ""}
            <button class="secondary small" onclick="openWeighIn('amend', true)">Keep my call / adjust → Amend</button>
            <button class="secondary small" onclick="openWeighIn('defer')">Park → Defer</button>
          </div>
        </div>`;
      }

      // Top Verdict & Recommended Action Hero
      const recAction = dc.interim_posture || dc.if_leading_holds || "";
      const tryBlindChip = (!meta.is_terminal && GATE_STATUSES.has(meta.status) && !st.revealedViaGate)
        ? `<button class="secondary small" onclick="startBlindReview()">Try Blind Review</button>` : "";
      html += `<div class="card">
        <div class="between" style="margin-bottom:6px;">
          <div class="row" style="gap:8px;">
            <span class="step-kicker" style="margin:0;">${isConsumer ? "Bottom Line" : "AI Verdict & Recommended Action"}</span>
            <span class="pill">${esc(plainPhia(effJ.estimative_probability))} · ${esc(plainConf(effJ.analytic_confidence))}</span>
          </div>
          ${tryBlindChip}
        </div>
        ${cal.outcome ? `<div class="subbox small" style="margin:8px 0; border-color:var(--primary);"><strong>Real-world outcome:</strong> <span class="mono">${esc(cal.outcome)}</span> ${cal.resolution_note ? `— ${esc(cal.resolution_note)}` : ""}</div>` : ""}
        ${claim.question ? `<div style="margin:10px 0 12px;">
          <div class="muted small" style="font-weight:600; margin-bottom:2px;">Question asked</div>
          <h1 class="question-title" style="margin:0 0 4px 0;">${esc(claim.question)}</h1>
          <div class="muted small">
            ${claim.scope ? `<span>${esc(claim.scope)}</span>` : ""}
            ${claim.timeframe ? `<span> · ${esc(claim.timeframe)}</span>` : ""}
            ${(dc.consumers && dc.consumers.length) ? `<span> · For: ${esc(dc.consumers.join(", "))}</span>` : ""}
          </div>
        </div>` : ""}
        <div class="muted small" style="font-weight:600; margin-bottom:2px;">Answer (verdict)</div>
        <blockquote class="claim">${esc(claim.statement || "")}</blockquote>`;

      if (recAction) {
        html += `<div class="subbox" style="margin-top:10px; border-color:${isGap ? "var(--warning)" : "var(--border)"};">
          <div class="small" style="font-weight:700; margin-bottom:2px;">${isGap ? "Safe action right now (while gaps stay open)" : "What to do (recommended action)"}</div>
          <div>${esc(recAction)}</div>
          ${dc.if_alternative_holds && !isGap ? `<div class="muted small" style="margin-top:6px;"><strong>If the alternative holds instead:</strong> ${esc(dc.if_alternative_holds)}</div>` : ""}
        </div>`;
      }

      if (meta.tier >= 2 && meta.unique_source_count <= 1 && !INACTIVE_STATUSES.has(meta.status)) {
        html += `<div class="warnbox">${formatSourceSummary(meta, evList.length)} — single-source concentration.</div>`;
      }
      if (!isConsumer && meta.tier === 3 && GATE_STATUSES.has(meta.status) && !st.revealedViaGate) {
        html += `<div class="muted small" style="margin-top:8px;">High-stakes assessment — click <strong>Try Blind Review</strong> above if you want to form your own call independently before relying on the AI.</div>`;
      }
      html += `</div>`;

      // "How the AI reached this call" — learning card
      html += `<div class="card">
        <div class="step-kicker">How the AI Reached This Call</div>
        <p style="margin:6px 0 0;">${formatNarrativeWithCitations(claim.narrative || "", validEvIds)}</p>`;

      if (!isConsumer && aiJ && (effJ.estimative_probability !== aiJ.estimative_probability || effJ.analytic_confidence !== aiJ.analytic_confidence)) {
        html += `<div class="subbox small" style="margin-top:10px;">
          <strong>Human override vs AI draft:</strong> AI said ${esc(plainPhia(aiJ.estimative_probability))} (${esc(aiJ.analytic_confidence || "—")}); current call is ${esc(plainPhia(effJ.estimative_probability))} (${esc(effJ.analytic_confidence || "—")}).
        </div>`;
      }

      if (achArt && !isConsumer) {
        const calc = st.achPreview || computeAchLocal(achArt.hypotheses || [], achArt._matrix_rows || [], st.cellOverrides, false);
        html += `<div class="subbox small" style="margin-top:12px;"><strong>Competing explanations checked:</strong> ${esc(plainAchSummary(achArt.hypotheses || [], calc))}</div>`;
      }

      if (scArt && Array.isArray(scArt.scenarios) && !isConsumer) {
        html += `<div class="grid3" style="margin-top:12px;">` + scArt.scenarios.map(sc =>
          `<div class="subbox small" style="${sc.framing === "baseline" ? "border-color:var(--primary);" : ""}">
            <div class="between" style="margin-bottom:4px;"><strong class="mono">${esc(sc.id)}</strong><span class="pill ${sc.framing === "baseline" ? "pri" : ""}">${esc((sc.framing || "").replace(/-/g, " "))}</span></div>
            <div style="font-weight:600; margin-bottom:3px;">${esc(sc.label)}</div>
            <div class="muted">${esc(sc.implications || "")}</div>
          </div>`
        ).join("") + `</div>`;
      }

      if (rec.collection_gaps && rec.collection_gaps.length) {
        html += `<div class="subbox small" style="margin-top:12px; border-color:var(--error);">
          <strong style="color:var(--error);">Missing evidence (${rec.collection_gaps.length} gap${rec.collection_gaps.length === 1 ? "" : "s"})</strong>
          <ul style="margin:6px 0 0 18px; padding:0;">${rec.collection_gaps.map(g => `<li><strong class="mono">${esc(g.id)}</strong> (${esc(g.priority)}): ${esc(g.gap)}</li>`).join("")}</ul>
        </div>`;
      }

      if (daArt && !isConsumer && daArt.flip_condition) {
        html += `<div class="subbox small" style="margin-top:12px;"><strong>What would change this call:</strong> ${esc(daArt.flip_condition)}</div>`;
      }
      html += `</div>`;

      // Key Assumptions to Watch (KAC)
      const kacArt = sats.find(a => a.technique === "kac");
      if (kacArt && !isConsumer) html += renderKacSection(kacArt, meta, st, false, false);

      // Collapsible Reference Drawers
      html += drawerHtml(
        "drawer-evidence",
        `Evidence & sources (${evList.length} item${evList.length === 1 ? "" : "s"})`,
        `<span class="pill">${st.verifiedEv.size} verified</span>`,
        `<div class="muted small" style="margin-bottom:8px;">${formatSourceSummary(meta, evList.length)}</div>` + renderEvidenceItems(evList, st, false, 0),
        evList.length <= 3 && !isConsumer
      );
      sats.filter(a => a.technique !== "kac" && a.technique !== "scenario-foresight").forEach(a => {
        html += renderSatDrawer(a, meta, st, false, false, isConsumer, false);
      });

      if (rec.links && rec.links.length) {
        const linkBody = rec.links.map(lk =>
          `<div class="subbox small" style="margin-bottom:6px;"><span class="pill">${esc(lk.relationship)}</span> → <strong class="mono">${esc(lk.target_id)}</strong>${lk.note ? ` — ${esc(lk.note)}` : ""}</div>`
        ).join("");
        html += drawerHtml("drawer-links", `Connected assessments & links (${rec.links.length})`, "", linkBody, false);
      }

      if (!isConsumer && rec.reviews && rec.reviews.length) {
        const histBody = rec.reviews.map(rv => `<div class="subbox small" style="margin-bottom:8px;">
          <div class="between"><span><strong>${esc(rv.review_id)}</strong> · ${esc(rv.reviewer)} · <strong>${esc(rv.decision)}</strong></span><span class="muted">${esc(rv.reviewed_at)}</span></div>
          <div style="margin-top:4px;">${esc(rv.rationale || "")}</div>
          ${(rv.changes_made && rv.changes_made.length) ? `<div class="muted" style="margin-top:3px;">Changes: ${esc(rv.changes_made.join("; "))}</div>` : ""}
          ${rv.audit_hash ? `<div class="muted mono" style="font-size:11px; margin-top:3px; word-break:break-all;">hash: ${esc(rv.audit_hash)}</div>` : ""}
        </div>`).join("");
        html += drawerHtml("drawer-history", `Review history (${rec.reviews.length})`, "", histBody, false);
      }

      // On-demand Weigh-In Card (hidden while just reading, opens when analyst clicks bottom bar!)
      if (!meta.is_terminal && st.weighInOpen) {
        const cliCmd = buildCliCommand(meta, st);
        const ovCount = Object.keys(st.cellOverrides).length + Object.keys(st.kacOverrides).length;
        const needAltStrict = meta.verification_profile === "strict";
        html += `<div class="card accent" id="weighInCard">
          <div class="between">
            <div class="step-kicker" style="margin:0;">Weigh In on ${esc(meta.assessment_id)}</div>
            <button class="ghost small" onclick="closeWeighIn()">Collapse</button>
          </div>
          <div class="disp-group">
            ${["endorse", "amend", "defer", "reject", "retract"].map(d => {
              const dis = d === "endorse" && isGap;
              return `<button class="disp-btn ${st.decision === d ? "active" : ""}" ${dis ? "disabled title=\"Cannot endorse a collection-gap assessment directly — use Amend or Defer.\"" : ""} onclick="setDecision('${d}')">${esc(d[0].toUpperCase() + d.slice(1))}</button>`;
            }).join("")}
          </div>
          ${isGap ? `<div class="muted small" style="margin-bottom:10px;">Paused for missing evidence. Use <strong>Defer</strong> to keep it open, or <strong>Amend</strong> to assign a likelihood and confidence.</div>` : ""}

          ${st.decision === "amend" ? `<div class="subbox" style="margin-bottom:12px;">
            <div class="small" style="font-weight:600; margin-bottom:8px;">Updated values${ovCount ? ` · <span style="color:var(--primary);">${ovCount} matrix/assumption override${ovCount === 1 ? "" : "s"} staged</span>` : ""}</div>
            <div class="grid2">
              <div class="field"><label>Updated likelihood</label><select onchange="setFieldLive('amendPhia', this.value)">
                <option value="">(keep current)</option>
                ${meta.phia_options.map(p => `<option value="${esc(p.id)}" ${st.amendPhia === p.id ? "selected" : ""}>${esc(plainPhia(p.id))}</option>`).join("")}
              </select></div>
              <div class="field"><label>Updated confidence</label><select onchange="setFieldLive('amendConf', this.value)">
                <option value="">(keep current)</option>
                ${meta.confidence_options.map(c => `<option value="${esc(c)}" ${st.amendConf === c ? "selected" : ""}>${esc(c[0].toUpperCase() + c.slice(1))}</option>`).join("")}
              </select></div>
            </div>
            <div class="field" style="margin-top:8px;"><label>Updated claim statement (optional)</label><input type="text" value="${esc(st.amendClaimStmt)}" oninput="setFieldLive('amendClaimStmt', this.value)" placeholder="(keep current)" /></div>
          </div>` : ""}

          <div class="grid2">
            <div class="field"><label>Reviewer ID</label><input type="text" class="mono" value="${esc(st.reviewer)}" oninput="setFieldLive('reviewer', this.value)" /></div>
            <div class="field"><label>Alternative weighed ${needAltStrict ? "* (min 10 chars)" : "(optional)"}</label><input type="text" value="${esc(st.altConsidered)}" oninput="setFieldLive('altConsidered', this.value)" placeholder="${needAltStrict ? "Strongest competing explanation considered" : "Optional note"}" /></div>
          </div>
          <div class="field" style="margin-top:10px;">
            <label>Rationale *</label>
            <textarea rows="2" oninput="setFieldLive('rationale', this.value)" placeholder="Brief note explaining your call">${esc(st.rationale)}</textarea>
          </div>
          ${st.feedback ? `<div class="${st.feedback.kind === "err" ? "errbox" : "warnbox"}">${esc(st.feedback.text)}</div>` : ""}
        </div>`;

        const advBody = `
          <div class="grid2" style="margin-bottom:12px;">
            <div class="field"><label>Dissemination clearance</label><select onchange="setFieldLive('clearance', this.value)">
              <option value="" ${st.clearance === "" ? "selected" : ""}>(unchanged)</option>
              ${meta.clearance_options.map(c => `<option value="${esc(c)}" ${st.clearance === c ? "selected" : ""}>${esc(c)}</option>`).join("")}
            </select></div>
            <div class="field"><label>Lifecycle &amp; export actions</label>
              <div class="row" style="gap:6px;">
                ${BOOT.mode === "live" ? `<button class="secondary small" ${BOOT.read_only ? "disabled" : ""} onclick="doStartReview()">Claim</button>` : ""}
                ${BOOT.mode === "live" ? `<button class="secondary small" ${BOOT.read_only ? "disabled" : ""} onclick="openLifecycleForm('supersede')">New version (v${meta.version + 1})</button>` : ""}
                ${BOOT.mode === "live" ? `<button class="secondary small" ${BOOT.read_only ? "disabled" : ""} onclick="openLifecycleForm('resolve')">Record outcome</button>` : ""}
                ${BOOT.mode === "live" ? `<button class="secondary small" onclick="downloadStix()">Export STIX 2.1</button>` : ""}
              </div>
            </div>
          </div>
          <div id="lifecycleSubForm" class="hidden subbox" style="margin-bottom:12px;"></div>
          <div class="subbox">
            <div class="between" style="margin-bottom:6px;"><span class="muted small mono">Equivalent CLI command</span><button class="secondary small" onclick="copyCli()">Copy CLI</button></div>
            <pre id="cliPreview" class="codebox mono">${esc(cliCmd)}</pre>
          </div>`;
        html += drawerHtml("drawer-advanced", "Advanced: Clearance, lifecycle & CLI command", "", advBody, BOOT.mode === "static");
      }
    }

    root.innerHTML = html;
    updateStickyBar();
  };

  window.startBlindReview = async function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const bm = meta.default_blind_view || "strict-blind";
    st.stage = 1;
    st.revealedViaGate = false;
    st.view = bm;
    st.unanchored = true;
    st.blindMode = bm === "light-blind" ? "light" : "strict";
    st.weighInOpen = false;
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  window.openWeighIn = function (decision, prefillFromBlind) {
    if (!activePayload) return;
    const st = getState(activePayload.meta);
    st.decision = decision || st.decision;
    st.weighInOpen = true;
    if (prefillFromBlind && decision === "amend") {
      if (st.blindPhia) st.amendPhia = st.blindPhia;
      if (st.blindConf) st.amendConf = st.blindConf;
    }
    renderWorkbench();
    setTimeout(() => {
      const card = document.getElementById("weighInCard");
      if (card) card.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 30);
  };

  window.closeWeighIn = function () {
    if (!activePayload) return;
    getState(activePayload.meta).weighInOpen = false;
    renderWorkbench();
  };

  window.selectBlindChoice = function (optId) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const rec = activePayload.record;
    const st = getState(meta);
    const info = getBlindOptions(rec, meta);
    const found = info.options.find(o => o.id === optId);
    if (!found) return;
    st.blindChoice = found.id;
    st.blindChoiceLabel = found.title;
    st.blindChoiceSkipLikelihood = Boolean(found.skipLikelihood);
    if (st.blindChoiceSkipLikelihood) {
      st.blindPhia = "";
      st.blindConf = "";
    }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.expandAllEvidence = function () {
    if (!activePayload) return;
    getState(activePayload.meta).showAllEvidence = true;
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.toggleEv = function (evId, checkboxEl) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const checked = checkboxEl ? checkboxEl.checked : !st.verifiedEv.has(evId);
    if (checked) st.verifiedEv.add(evId); else st.verifiedEv.delete(evId);
    const itemEl = document.getElementById(`ev-item-${evId}`);
    if (itemEl) itemEl.classList.toggle("checked", checked);
    const pill = document.getElementById("evCountPill");
    if (pill) {
      const total = (activePayload.record.evidence || []).length;
      pill.textContent = `${st.verifiedEv.size} of ${total} checked`;
      pill.className = `pill ${st.verifiedEv.size >= 1 ? "ok" : ""}`;
    }
    const cli = document.getElementById("cliPreview");
    if (cli) cli.textContent = buildCliCommand(meta, st);
    updateStickyBar();
  };

  window.toggleKac = function (kacId, checkboxEl) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const checked = checkboxEl ? checkboxEl.checked : !st.reviewedKac.has(kacId);
    if (checked) st.reviewedKac.add(kacId); else st.reviewedKac.delete(kacId);
    if (checkboxEl && checkboxEl.closest(".ev-item")) {
      checkboxEl.closest(".ev-item").classList.toggle("checked", checked);
    }
    const cli = document.getElementById("cliPreview");
    if (cli) cli.textContent = buildCliCommand(meta, st);
    updateStickyBar();
  };

  window.setFieldLive = function (field, val) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st[field] = val;
    if (field === "reviewer") persistReviewer(val);
    if (field === "altConsidered") {
      const needAlt = meta.verification_profile !== "lightweight";
      const ctr = document.getElementById("altCounter");
      if (ctr) ctr.textContent = `${val.trim().length} / ${needAlt ? "10 min · " : ""}300 max`;
    }
    const cli = document.getElementById("cliPreview");
    if (cli) cli.textContent = buildCliCommand(meta, st);
    updateStickyBar();
  };

  window.setScratchCell = function (ck, val) {
    if (!activePayload) return;
    const st = getState(activePayload.meta);
    if (!val) delete st.scratchScores[ck]; else st.scratchScores[ck] = val;
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.setAchOverride = async function (ck, baseVal, newVal) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    if (newVal === baseVal) delete st.cellOverrides[ck];
    else { st.cellOverrides[ck] = newVal; st.decision = "amend"; }
    const specs = Object.entries(st.cellOverrides).map(([k, v]) => `${k}=${v}`);
    if (BOOT.mode === "live" && specs.length) {
      const res = await apiPost("/api/ach/preview", { assessment_id: meta.assessment_id, version: meta.version, overrides: specs });
      if (res.ok && res.data) {
        st.achPreview = {
          totals: res.data.scores,
          margin: res.data.sensitivity.score_margin,
          closeCall: res.data.sensitivity.close_call,
          tied: res.data.sensitivity.tied_leading_hypothesis_ids || (res.data.leading_hypothesis_id ? [res.data.leading_hypothesis_id] : []),
          leading: res.data.leading_hypothesis_id
        };
      }
    } else {
      st.achPreview = null;
    }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.resetAchOverrides = function () {
    if (!activePayload) return;
    const st = getState(activePayload.meta);
    st.cellOverrides = {}; st.achPreview = null;
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.setKacOverride = function (id, baseVal, newVal) {
    if (!activePayload) return;
    const st = getState(activePayload.meta);
    if (newVal === baseVal) delete st.kacOverrides[id];
    else { st.kacOverrides[id] = newVal; st.decision = "amend"; }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.setDecision = function (val) {
    if (!activePayload) return;
    getState(activePayload.meta).decision = val;
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "instant" });
  };

  window.skipBlindGate = async function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st.stage = 2;
    st.revealedViaGate = false;
    st.unanchored = false;
    st.blindMode = "none";
    st.view = "full";
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: "smooth" });
    toast("Skipped blind review — recorded as anchored review.");
  };

  window.completeStage1 = async function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st.stage = 2;
    st.revealedViaGate = true;
    st.view = "full";
    st.openDrawers.delete("drawer-evidence");
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  window.copyCli = function () {
    if (!activePayload) return;
    copyStr(buildCliCommand(activePayload.meta, getState(activePayload.meta)), "Copied equivalent CLI command.");
  };

  window.showMarkdownModal = function () {
    if (!activePayload) return;
    openModal(`${activePayload.meta.assessment_id} — Markdown`, activePayload.markdown || "", [{ text: activePayload.meta.view, cls: "pri" }], null, activePayload.markdown || "");
  };

  window.openSnapshot = async function (evId) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    try {
      let snap;
      if (BOOT.mode === "static") {
        const entry = STATIC_BUNDLE.records[meta.key];
        snap = entry && entry.snapshots && entry.snapshots[evId];
        if (!snap) throw new Error("Saved copy not bundled in this offline snapshot.");
      } else {
        snap = await apiGet(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/snapshot/${encodeURIComponent(evId)}?version=${meta.version}`);
      }
      const badges = [{ text: "Saved copy (plain text)", cls: "" }];
      if (snap.verified) badges.push({ text: "Integrity verified (SHA-256)", cls: "ok" });
      else if (snap.snapshot_ref) badges.push({ text: "Unverified / mismatch", cls: "err" });
      const parts = [];
      if (snap.snapshot_ref) parts.push(`File: ${snap.snapshot_ref}`);
      if (snap.content_hash) parts.push(`Hash: ${snap.content_hash}`);
      if (snap.truncated) parts.push(`[Truncated — total ${snap.total_bytes} bytes]`);
      if (snap.content) parts.push("", snap.content);
      else if (snap.missing) parts.push("", "(Saved copy file is missing on disk.)");
      if (snap.workpaper_ref) parts.push("", `--- Workpaper: ${snap.workpaper_ref} ---`, snap.workpaper_content || "(missing)");
      openModal(`${meta.assessment_id} · ${evId}`, parts.join("\n"), badges, snap.hash_error || null, snap.content || "");
    } catch (err) {
      toast(err.message, true);
    }
  };

  window.downloadStix = function () {
    if (!activePayload) return;
    window.location.href = `/api/assessments/${encodeURIComponent(activePayload.meta.assessment_id)}/stix?version=${activePayload.meta.version}`;
  };

  window.downloadStaticUpdatedJson = function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const copy = JSON.parse(JSON.stringify(activePayload.record));
    delete copy._matrix_rows;
    if (st.decision === "amend") {
      if (st.amendPhia) copy.judgment.effective_judgment.estimative_probability = st.amendPhia;
      if (st.amendConf) copy.judgment.effective_judgment.analytic_confidence = st.amendConf;
      copy.judgment.effective_judgment.set_by = "human-overridden";
    } else if (st.decision === "endorse") {
      copy.judgment.effective_judgment.set_by = "human-endorsed";
    }
    const statusMap = { endorse: "endorsed", amend: "amended", defer: "deferred", reject: "rejected", retract: "retracted" };
    copy.status = statusMap[st.decision] || copy.status;
    downloadBlob(`${meta.assessment_id}-v${meta.version}-draft-preview.json`, JSON.stringify(copy, null, 2) + "\n", "application/json");
    toast("Draft preview downloaded — run the copied CLI command to validate and finalize.");
  };

  window.doStartReview = async function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/start-review`, {
      version: meta.version, reviewer: st.reviewer || null, if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) {
      st.feedback = { kind: "err", text: (res.data.errors || [res.data.error]).filter(Boolean).join("\n") };
      renderWorkbench(); return;
    }
    st.feedback = null;
    toast(`Status updated to ${plainStatus(res.data.summary.status)}.`);
    await refreshWorkspace();
  };

  window.submitLiveReview = async function () {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const body = {
      version: meta.version,
      decision: st.decision,
      reviewer: st.reviewer,
      rationale: st.rationale,
      if_updated_at: meta.lock_timestamp
    };
    if (st.decision === "endorse" || st.decision === "amend") {
      body.verified_evidence_refs = Array.from(st.verifiedEv);
      body.reviewed_assumption_ids = Array.from(st.reviewedKac);
      body.alternative_considered = st.altConsidered || null;
      body.unanchored = st.unanchored;
      body.blind_mode = st.blindMode;
    }
    if (st.clearance) body.clearance = st.clearance;
    if (st.decision === "amend") {
      if (st.amendPhia) body.phia = st.amendPhia;
      if (st.amendConf) body.confidence = st.amendConf;
      if (st.amendClaimStmt) body.claim_statement = st.amendClaimStmt;
      body.cell_overrides = Object.entries(st.cellOverrides).map(([k, v]) => `${k}=${v}`);
      body.assumption_overrides = Object.entries(st.kacOverrides).map(([k, v]) => `${k}=${v}`);
    }
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/review`, body);
    if (!res.ok) {
      st.feedback = { kind: "err", text: (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not save review.") };
      renderWorkbench();
      return;
    }
    st.cellOverrides = {}; st.kacOverrides = {}; st.achPreview = null;
    st.feedback = (res.data.warnings && res.data.warnings.length) ? { kind: "warn", text: res.data.warnings.join("\n") } : null;
    toast(`Saved ${res.data.summary.decision} → ${plainStatus(res.data.summary.status)}.`);
    await refreshWorkspace();
  };

  window.openLifecycleForm = function (kind) {
    const box = document.getElementById("lifecycleSubForm");
    if (!box || !activePayload) return;
    const st = getState(activePayload.meta);
    if (kind === "supersede") {
      box.innerHTML = `<div class="small" style="font-weight:600; margin-bottom:8px;">Start version ${activePayload.meta.version + 1}</div>
        <div class="grid2"><div class="field"><label>Reason *</label><input id="lcRat" type="text" placeholder="New evidence or dependency update" /></div>
        <div class="field"><label>Reviewer *</label><input id="lcRev" type="text" class="mono" value="${esc(st.reviewer)}" /></div></div>
        <div class="row" style="margin-top:8px; justify-content:flex-end;">
          <button class="secondary small" onclick="document.getElementById('lifecycleSubForm').classList.add('hidden')">Cancel</button>
          <button class="primary small" onclick="doSupersede()">Create v${activePayload.meta.version + 1}</button>
        </div>`;
    } else {
      box.innerHTML = `<div class="small" style="font-weight:600; margin-bottom:8px;">Record real-world outcome</div>
        <div class="grid2"><div class="field"><label>Outcome</label><select id="lcOut"><option value="confirmed">Confirmed</option><option value="falsified">Falsified</option><option value="prevented-by-action">Prevented by action</option><option value="indeterminate">Indeterminate</option></select></div>
        <div class="field"><label>Note *</label><input id="lcNote" type="text" placeholder="What happened?" /></div></div>
        <div class="row" style="margin-top:8px; justify-content:flex-end;">
          <button class="secondary small" onclick="document.getElementById('lifecycleSubForm').classList.add('hidden')">Cancel</button>
          <button class="primary small" onclick="doResolve()">Save outcome</button>
        </div>`;
    }
    box.classList.remove("hidden");
  };

  window.doSupersede = async function () {
    const meta = activePayload.meta;
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/supersede`, {
      version: meta.version,
      reviewer: (document.getElementById("lcRev").value || "").trim(),
      rationale: (document.getElementById("lcRat").value || "").trim(),
      if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) { toast((res.data.errors || [res.data.error]).join(" | "), true); return; }
    toast(`Created ${meta.assessment_id} v${res.data.summary.new_version}.`);
    await refreshWorkspace();
    await loadAssessment(meta.assessment_id, res.data.summary.new_version, true);
  };

  window.doResolve = async function () {
    const meta = activePayload.meta;
    const out = document.getElementById("lcOut").value;
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/resolve`, {
      version: meta.version,
      outcome: out,
      note: (document.getElementById("lcNote").value || "").trim(),
      resolved_by: getState(meta).reviewer,
      if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) { toast((res.data.errors || [res.data.error]).join(" | "), true); return; }
    toast(`Outcome recorded (${out}).`);
    await refreshWorkspace();
  };

  // GRAPH & IMPACT MAP
  window.jumpBlast = async function (target) {
    document.getElementById("blastInput").value = target;
    switchTab("graph");
    await runBlast(target);
  };
  window.runBlastFromInput = async function () {
    const t = (document.getElementById("blastInput").value || "").trim();
    if (t) await runBlast(t);
  };
  window.clearBlast = function () {
    activeBlast = null;
    document.getElementById("blastInput").value = "";
    renderGraph(); renderBlastPanel();
  };

  function localBlast(target) {
    const g = workspace.graph || { nodes: [], edges: [] };
    const direct = {};
    g.edges.forEach(e => {
      if (e.rel === "supersedes") return;
      if (e.source === target && e.target.includes("@v")) {
        const aid = e.target.split("@v")[0];
        (direct[aid] = direct[aid] || []).push(`${e.rel} -> ${target}`);
      }
    });
    const ids = Object.keys(direct).sort();
    return { target, direct, transitive: {}, impacted_ids: ids, impacted_count: ids.length };
  }

  async function runBlast(target) {
    try {
      activeBlast = BOOT.mode === "static"
        ? localBlast(target)
        : await apiGet(`/api/blast-radius?target=${encodeURIComponent(target)}`);
      renderGraph(); renderBlastPanel();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderGraph() {
    const svg = document.getElementById("graphSvg");
    const g = workspace.graph || { nodes: [], edges: [], width: 880, height: 400 };
    svg.setAttribute("viewBox", `0 0 ${g.width || 880} ${g.height || 400}`);
    const byId = {};
    g.nodes.forEach(n => { byId[n.id] = n; });
    const hlNodes = new Set();
    if (activeBlast) {
      hlNodes.add(activeBlast.target);
      (activeBlast.impacted_ids || []).forEach(aid => {
        g.nodes.forEach(n => { if (n.assessment_id === aid && n.is_active) hlNodes.add(n.id); });
      });
    }
    const hasHl = hlNodes.size > 0;
    let out = `<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="var(--muted)" /></marker></defs>`;
    g.edges.forEach(e => {
      const a = byId[e.source], b = byId[e.target];
      if (!a || !b) return;
      const hit = hasHl && hlNodes.has(e.source) && hlNodes.has(e.target);
      const op = hasHl ? (hit ? "1" : "0.18") : "0.75";
      const dx = b.x >= a.x ? 1 : -1;
      const x1 = a.x + dx * 76, x2 = b.x - dx * 78;
      const mx = (x1 + x2) / 2, my = (a.y + b.y) / 2 - 5;
      out += `<g opacity="${op}">
        <line x1="${x1}" y1="${a.y}" x2="${x2}" y2="${b.y}" stroke="${hit ? "var(--primary)" : "var(--border)"}" stroke-width="${hit ? 2.4 : 1.3}" marker-end="url(#arr)" />
        <text x="${mx}" y="${my}" text-anchor="middle" fill="var(--muted)" font-size="12" class="mono">${esc(e.label)}</text>
      </g>`;
    });
    g.nodes.forEach(n => {
      const stroke = n.kind === "assumption" ? "var(--chart-3)" : n.kind === "source_group" ? "var(--chart-1)" : n.kind === "external" ? "var(--muted)" : statusColor(n.status);
      const hit = hasHl && hlNodes.has(n.id);
      const op = hasHl ? (hit ? "1" : "0.26") : "1";
      const rx = n.kind === "assessment" ? 8 : 18;
      const clickTarget = n.kind === "assessment" ? `${n.assessment_id}` : n.id;
      out += `<g class="node-g" opacity="${op}" onclick="onNodeClick('${esc(clickTarget)}', '${esc(n.kind)}', '${esc(n.assessment_id || "")}', ${Number(n.version || 0)})">
        <rect x="${n.x - 76}" y="${n.y - 26}" width="152" height="52" rx="${rx}" fill="var(--card)" stroke="${hit ? "var(--primary)" : stroke}" stroke-width="${hit ? 2.5 : 1.5}" />
        <text x="${n.x}" y="${n.y - 4}" text-anchor="middle" fill="var(--fg)" font-weight="600" font-size="12" class="mono">${esc(String(n.label).slice(0, 19))}</text>
        <text x="${n.x}" y="${n.y + 14}" text-anchor="middle" fill="var(--muted)" font-size="12">${esc(String(n.sub || "").slice(0, 21))}</text>
      </g>`;
    });
    svg.innerHTML = out;
  }

  window.onNodeClick = async function (target, kind, aid, ver) {
    document.getElementById("blastInput").value = target;
    await runBlast(target);
    if (kind === "assessment" && aid && ver) {
      const panel = document.getElementById("blastPanel");
      const openBtn = document.createElement("button");
      openBtn.className = "secondary";
      openBtn.style.marginTop = "8px";
      openBtn.textContent = `Open ${aid} (v${ver}) in Review →`;
      openBtn.onclick = () => selectAssessment(aid, ver);
      panel.appendChild(openBtn);
    }
  };

  function renderBlastPanel() {
    const p = document.getElementById("blastPanel");
    if (!activeBlast) {
      p.innerHTML = `<span class="muted">Click any node above to see which assessments depend on it.</span>`;
      return;
    }
    const entries = Object.entries(activeBlast.direct || {}).concat(Object.entries(activeBlast.transitive || {}));
    const canFlag = BOOT.mode === "live" && !BOOT.read_only && (activeBlast.impacted_count || 0) > 0;
    p.innerHTML = `<div class="between" style="border-bottom:1px solid var(--border); padding-bottom:8px;">
      <div><strong>Impact of:</strong> <span class="pill mono">${esc(activeBlast.target)}</span> <span class="muted" style="margin-left:8px;">Affected: <strong>${Number(activeBlast.impacted_count || 0)}</strong></span></div>
      ${canFlag ? `<button class="warn" onclick="flagBlastImpacted()">Flag affected as needs re-check</button>` : ""}
    </div>` +
    (entries.length
      ? `<div style="display:flex; flex-direction:column; gap:6px; margin-top:10px;">` + entries.map(([aid, whyList]) => {
          const recItem = (workspace.items || []).find(i => i.assessment_id === aid && !INACTIVE_STATUSES.has(i.status));
          return `<div class="subbox between"><span><strong class="mono">${esc(aid)}</strong> — <span class="muted small mono">${esc(whyList.join("; "))}</span></span>${recItem ? `<button class="secondary small" onclick="selectAssessment('${esc(aid)}', ${Number(recItem.version)})">Open →</button>` : ""}</div>`;
        }).join("") + `</div>`
      : `<div class="muted" style="margin-top:8px;">No active downstream assessments depend on this item.</div>`);
  }

  window.flagBlastImpacted = async function () {
    if (!activeBlast) return;
    const res = await apiPost("/api/blast-radius/flag", { target: activeBlast.target, reviewer: savedReviewer() });
    if (!res.ok) { toast(res.data.error || "Flag failed.", true); return; }
    toast(`Flagged ${(res.data.flagged_needs_review || []).join(", ") || "none"} as needs re-check.`);
    await refreshWorkspace();
    await runBlast(activeBlast.target);
  };

  async function init() {
    safeThemeInit();
    try {
      workspace = BOOT.mode === "static"
        ? ((STATIC_BUNDLE && STATIC_BUNDLE.workspace) || workspace)
        : await apiGet("/api/workspace");
      updateHeader();
      populateClaimTypeFilter();
      renderArchive();
      const first = (workspace.items || []).find(i => !INACTIVE_STATUSES.has(i.status)) || (workspace.items || [])[0];
      if (first) await loadAssessment(first.assessment_id, first.version, true);
    } catch (err) {
      document.getElementById("viewWorkbench").innerHTML = `<div class="card err"><strong>Startup error:</strong> ${esc(err.message)}</div>`;
    }
  }

  init();
})();
</script>
</body>
</html>
"""
