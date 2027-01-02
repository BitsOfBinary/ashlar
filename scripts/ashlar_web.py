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

import base64
import copy
import hashlib
import http.server
import ipaddress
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
WINDOWS_RESERVED_STEMS: set[str] = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
MAX_PREVIEW_HYPOTHESES = 12
MAX_PREVIEW_ROWS = 200


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _normalize_host_header(raw_host: str) -> str:
    h = (raw_host or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    if h.count(":") == 1:
        return h.rsplit(":", 1)[0]
    return h


def _sanitize_download_stem(raw_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw_id or "")).strip("._")[:80]
    return cleaned or "assessment"


def _is_safe_out_filename(name: str) -> bool:
    if not GRAPH_SAFE_OUT_FILENAME_RE.fullmatch(name):
        return False
    stem = Path(name).stem.upper()
    if stem in WINDOWS_RESERVED_STEMS:
        return False
    return True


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
    *,
    cache: dict[str, list[tuple[int, bool, Path]]] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Locate an assessment file by ID (and optional version), preferring highest active version."""
    dir_res = directory.resolve()
    matches: list[tuple[int, bool, Path, dict[str, Any]]] = []
    cached_entries = cache.get(assessment_id) if cache is not None else None
    if cached_entries is not None:
        for ver, _is_active, p in cached_entries:
            if version is not None and ver != version:
                continue
            p_res = p.resolve()
            if not p_res.is_file() or not p_res.is_relative_to(dir_res):
                continue
            try:
                rec = cti_assess.load_record(p_res)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if rec.get("assessment_id") != assessment_id:
                continue
            is_active = rec.get("status") not in cti_assess.INACTIVE_STATUSES
            matches.append((int(rec.get("version", 1)), is_active, p_res, rec))
    if not matches:
        for p in cti_assess.discover_assessment_files(directory):
            p_res = p.resolve()
            if not p_res.is_relative_to(dir_res):
                continue
            rec = cti_assess.load_record(p_res)
            if rec.get("assessment_id") != assessment_id:
                continue
            ver = int(rec.get("version", 1))
            if version is not None and ver != version:
                continue
            is_active = rec.get("status") not in cti_assess.INACTIVE_STATUSES
            matches.append((ver, is_active, p_res, rec))
    if not matches:
        suffix = f"@v{version}" if version is not None else ""
        raise FileNotFoundError(f"Assessment '{assessment_id}{suffix}' not found in workspace.")
    if version is None:
        active = [m for m in matches if m[1]]
        pool = active if active else matches
        pool.sort(key=lambda item: item[0], reverse=True)
        _, _, p, rec = pool[0]
        return p, rec
    matches.sort(key=lambda item: item[0], reverse=True)
    _, _, p, rec = matches[0]
    return p, rec


def _build_id_cache(records: list[tuple[Path, dict[str, Any]]], directory: Path) -> dict[str, list[tuple[int, bool, Path]]]:
    dir_res = directory.resolve()
    idx: dict[str, list[tuple[int, bool, Path]]] = defaultdict(list)
    for p, rec in records:
        p_res = p.resolve()
        if not p_res.is_relative_to(dir_res):
            continue
        aid = rec.get("assessment_id")
        if isinstance(aid, str) and aid:
            ver = int(rec.get("version", 1))
            is_active = rec.get("status") not in cti_assess.INACTIVE_STATUSES
            idx[aid].append((ver, is_active, p_res))
    return dict(idx)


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
        sg_raw = ev.get("source_grading")
        sg: dict[str, Any] = sg_raw if isinstance(sg_raw, dict) else {}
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


def _load_workspace_records(directory: Path) -> list[tuple[Path, dict[str, Any]]]:
    dir_res = directory.resolve()
    out: list[tuple[Path, dict[str, Any]]] = []
    for p in cti_assess.discover_assessment_files(directory):
        p_res = p.resolve()
        if not p_res.is_relative_to(dir_res):
            continue
        out.append((p_res, cti_assess.load_record(p_res)))
    return out


def _enrich_l0_with_questions(
    items: list[dict[str, Any]],
    base_dir: Path,
    *,
    records_by_rel: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attach neutral claim.question in memory for queue rail labels without mutating index.jsonl."""
    enriched: list[dict[str, Any]] = []
    dir_res = base_dir.resolve()
    for item in items:
        copy_item = dict(item)
        rel = copy_item.get("path")
        if isinstance(rel, str) and rel and not copy_item.get("question"):
            try:
                rec = records_by_rel.get(rel) if records_by_rel is not None else None
                if rec is None:
                    fp = (base_dir / rel).resolve()
                    if fp.is_file() and fp.is_relative_to(dir_res):
                        rec = cti_assess.load_record(fp)
                if isinstance(rec, dict):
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

    tg_raw = data.get("team_governance")
    tg: dict[str, Any] = tg_raw if isinstance(tg_raw, dict) else {}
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
            claim_obj.pop("title", None)
            claim_obj.pop("tested_hypothesis_ids", None)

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
            prov.pop("formal_workpaper_ref", None)
            if is_strict:
                prov.pop("skill_chain", None)
                prov.pop("model", None)
                prov.pop("reasoning_effort", None)
                prov.pop("model_source", None)
                prov.pop("execution_mode", None)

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
                if isinstance(art.get("hypotheses"), list) and len(art["hypotheses"]) > 1:
                    art["hypotheses"].sort(
                        key=lambda h: hashlib.sha256(
                            f"{aid}:{h.get('id', '') if isinstance(h, dict) else ''}".encode("utf-8")
                        ).digest()
                    )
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
            prov.pop("formal_workpaper_ref", None)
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

    blind_path_map: dict[str, int] | None = None
    orig_dc = data.get("decision_context")
    if not is_blind and isinstance(orig_dc, dict) and orig_dc.get("if_leading_holds") and orig_dc.get("if_alternative_holds"):
        flipped = hashlib.sha256(aid.encode("utf-8")).digest()[0] % 2 == 1
        blind_path_map = {
            "leading_index": 1 if flipped else 0,
            "alternative_index": 0 if flipped else 1,
        }

    latest_needs_review_reason: str | None = None
    if status == "needs-review":
        for rv in reversed(data.get("reviews") or []):
            if isinstance(rv, dict) and (rv.get("decision") == "flag-needs-review" or rv.get("rationale")):
                latest_needs_review_reason = str(rv.get("rationale") or "").strip() or None
                if latest_needs_review_reason:
                    break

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
        "owner": tg.get("owner"),
        "review_by": tg.get("review_by"),
        "review_sla": tg.get("review_sla"),
        "dissemination_clearance": tg.get("dissemination_clearance"),
        "blind_audit_sample": bool(tg.get("blind_audit_sample", False)),
        "latest_needs_review_reason": latest_needs_review_reason,
        "blind_path_map": blind_path_map,
        "phia_options": [
            {"id": k, "label": cti_assess.PHIA_DISPLAY[k], "midpoint": cti_assess.PHIA_MIDPOINTS[k]}
            for k in cti_assess.PHIA_ORDER
        ],
        "confidence_options": list(cti_assess.CONFIDENCE_ORDER.keys()),
        "clearance_options": sorted(cti_assess.VALID_DISSEMINATION_CLEARANCES),
        "assumption_statuses": sorted(cti_assess.VALID_ASSUMPTION_STATUSES),
        "reasoning_effort_options": ["none", "low", "medium", "high", "max"],
        "model_source_options": ["runtime", "user-declared", "self-reported"],
        "execution_mode_options": ["isolated-subagents", "single-context", "api-pipeline", "human-only"],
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
    requires_override = False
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
        requires_override = True
        return {
            "assessment_id": data.get("assessment_id"),
            "version": int(data.get("version", 1)),
            "evidence_id": ev_id,
            "snapshot_ref": ev_match.get("snapshot_ref"),
            "content_hash": ev_match.get("content_hash"),
            "captured_at": ev_match.get("captured_at"),
            "verified": False,
            "requires_override": True,
            "hash_error": hash_error,
            "missing": False,
            "same_as": None,
            "truncated": False,
            "total_bytes": None,
            "content": None,
            "workpaper_ref": ev_match.get("workpaper_ref"),
            "workpaper_content": None,
            "workpaper_missing": False,
            "untrusted_notice": cti_assess.L2_SECURITY_NOTICE,
        }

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
        "requires_override": requires_override,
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


def build_workspace_graph(
    directory: Path,
    *,
    active_only: bool = False,
    records: list[tuple[Path, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Build node-link topology of assessments, #A# anchors, source groups, and links."""
    loaded = records if records is not None else _load_workspace_records(directory)
    filtered: list[tuple[Path, dict[str, Any]]] = []
    for p, rec in loaded:
        if active_only and rec.get("status") in cti_assess.INACTIVE_STATUSES:
            continue
        filtered.append((p, rec))
    records = filtered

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
        ev_refs: list[dict[str, str]] = []
        for ev in rec.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            sref = str(ev.get("source_ref") or "").strip()
            snap_ref = str(ev.get("snapshot_ref") or "").strip()
            if sref or snap_ref:
                entry: dict[str, str] = {"id": str(ev.get("id") or "?")}
                if sref:
                    entry["source_ref"] = sref
                if snap_ref:
                    entry["snapshot_ref"] = snap_ref
                ev_refs.append(entry)
        interop_obj = rec.get("interop")
        stix_refs = [
            str(sr).strip()
            for sr in (interop_obj.get("stix_refs") or [])
            if isinstance(sr, str) and sr.strip()
        ] if isinstance(interop_obj, dict) else []

        kac_count = 0
        high_risk_kac_count = 0
        for art in rec.get("sat_artifacts") or []:
            if isinstance(art, dict) and art.get("technique") == "kac":
                for a in art.get("assumptions") or []:
                    if isinstance(a, dict) and isinstance(a.get("id"), str) and a["id"]:
                        kac_count += 1
                        if str(a.get("fragility") or "") == "high":
                            high_risk_kac_count += 1

        # Keep unreviewed titles neutral (prefer explicit title or short question)
        display_title = (
            claim.get("title")
            or (claim.get("question") if status in UNREVIEWED_GATE_STATUSES else claim.get("statement"))
            or claim.get("type", "")
        )
        full_title = str(display_title).strip()
        nodes_map[node_id] = {
            "id": node_id,
            "assessment_id": aid,
            "version": ver,
            "kind": "assessment",
            "label": f"{aid} (v{ver})",
            "sub": full_title[:60],
            "full_title": full_title,
            "status": status,
            "tier": rec.get("tier"),
            "claim_type": claim.get("type"),
            "unique_source_count": cti_assess.compute_unique_source_count(rec),
            "derived_count": derived_cnt,
            "kac_count": kac_count,
            "high_risk_kac_count": high_risk_kac_count,
            "evidence_refs": ev_refs,
            "stix_refs": stix_refs,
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
                    "statement": "",
                    "impact_if_wrong": "",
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
                            a_status = str(a.get("status") or "unverified")
                            stmt = str(a.get("statement") or "").strip()
                            impact = str(a.get("impact_if_wrong") or "").strip()
                            nodes_map[a_node_id] = {
                                "id": a_node_id,
                                "assessment_id": aid,
                                "assumption_id": a["id"],
                                "kind": "assumption",
                                "label": a_node_id,
                                "sub": stmt[:60] if stmt else f"{frag.upper()} KAC ({a_status})",
                                "statement": stmt,
                                "impact_if_wrong": impact,
                                "fragility": frag,
                                "status": a_status,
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

    sg_assessments: dict[str, set[str]] = defaultdict(set)
    for (sg_node_id, asm_node_id), ev_ids in sorted(sg_edges_acc.items()):
        sg_assessments[sg_node_id].add(asm_node_id)
        lbl = f"{len(ev_ids)} refs" if len(ev_ids) > 1 else "1 ref"
        note = ", ".join(ev_ids)
        _add_edge(sg_node_id, asm_node_id, "source_group", lbl, note)

    # Annotate sharing metadata for client-side filtering & inspector UI
    assump_refs: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        src_n = nodes_map.get(e["source"])
        tgt_n = nodes_map.get(e["target"])
        if src_n and src_n["kind"] == "assumption" and tgt_n and tgt_n["kind"] == "assessment":
            if tgt_n["id"] != src_n.get("parent_id"):
                assump_refs[src_n["id"]].add(tgt_n["id"])

    for nid, n in nodes_map.items():
        if n["kind"] == "assumption":
            ref_cnt = len(assump_refs.get(nid, set()))
            n["referenced_by_count"] = ref_cnt
            n["is_shared"] = ref_cnt > 0
        elif n["kind"] == "source_group":
            acnt = len(sg_assessments.get(nid, set()))
            n["assessment_count"] = acnt
            n["is_shared"] = acnt >= 2
            n["sub"] = f"Shared by {acnt} assessments" if acnt >= 2 else "Used by 1 assessment"

    nodes = list(nodes_map.values())
    return {
        "nodes": nodes,
        "edges": edges,
        "width": 920,
        "height": 380,
    }


def _detect_tlp_warning(
    files: list[Path],
    *,
    records: list[tuple[Path, dict[str, Any]]] | None = None,
) -> str | None:
    """Return a TLP dissemination reminder if any exported record carries restricted markings."""
    source_pairs = records if records is not None else [(p, cti_assess.load_record(p)) for p in files]
    flagged: list[str] = []
    for p, rec in source_pairs:
        aid = str(rec.get("assessment_id") or p.name)
        tg_raw = rec.get("team_governance")
        tg: dict[str, Any] = tg_raw if isinstance(tg_raw, dict) else {}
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
    """Serialize JSON safely for embedding inside an HTML <script> tag."""
    return (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _script_sha256_b64(body: str) -> str:
    return base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")


def _render_spa_html(
    boot_config: dict[str, Any],
    static_bundle: dict[str, Any] | None = None,
    *,
    csp_nonce: str | None = None,
) -> str:
    boot_json = _safe_json_for_script(boot_config)
    bundle_tag = ""
    if static_bundle is not None:
        bundle_json = _safe_json_for_script(static_bundle)
        bundle_tag = f'<script id="ashlar-static-bundle" type="application/json">{bundle_json}</script>'
    nonce_attr = f' nonce="{csp_nonce}"' if csp_nonce else ""
    html = (
        _SPA_HTML_TEMPLATE
        .replace("__ASHLAR_SCRIPT_NONCE__", nonce_attr)
        .replace("__ASHLAR_BOOT_JSON__", boot_json)
        .replace("__ASHLAR_STATIC_BUNDLE_TAG__", bundle_tag)
    )
    meta_csp = ""
    if static_bundle is not None and not csp_nonce:
        hashes: list[str] = []
        for m in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", html, re.S):
            attrs = m.group("attrs")
            if 'type="application/json"' in attrs:
                continue
            hashes.append(f"'sha256-{_script_sha256_b64(m.group('body'))}'")
        src_expr = " ".join(hashes) if hashes else "'none'"
        meta_csp = (
            f'<meta http-equiv="Content-Security-Policy" content="'
            f"default-src 'none'; script-src {src_expr}; style-src 'unsafe-inline'; "
            f"img-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
            f'" />'
        )
    return html.replace("__ASHLAR_META_CSP__", meta_csp)


def _scrub_l0_for_blind_export(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    for k in ("claim_statement", "phia", "confidence", "set_by", "fragile_assumptions", "links", "model", "reasoning_effort", "model_source", "execution_mode"):
        out.pop(k, None)
    return out


def _scrub_l0_for_consumer_export(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    for k in ("set_by", "model", "reasoning_effort", "model_source", "execution_mode"):
        out.pop(k, None)
    return out


def export_workspace_html(
    target_path: Path,
    output_path: Path | None = None,
    *,
    active_only: bool = False,
    include_snapshots: bool = False,
    max_snapshot_bytes: int = cti_assess.DEFAULT_MAX_SNAPSHOT_BYTES,
    views: tuple[str, ...] | None = None,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> tuple[str, dict[str, Any]]:
    """Build a portable, offline single-file HTML bundle of assessment(s)."""
    files = cti_assess.discover_assessment_files(target_path)
    if not files:
        raise FileNotFoundError(f"No assessment JSON files found at '{target_path}'.")
    base_dir = target_path if target_path.is_dir() else target_path.parent

    allowed_views: tuple[str, ...] = views if views is not None else ("strict-blind", "light-blind", "full", "consumer")
    for vname in allowed_views:
        if vname not in VALID_UI_VIEWS:
            raise ValueError(f"Invalid export view '{vname}'. Allowed: {sorted(VALID_UI_VIEWS)}")
    is_blind_only = set(allowed_views).issubset({"strict-blind", "light-blind"})
    is_consumer_only = allowed_views == ("consumer",)

    l0_entries: list[dict[str, Any]] = []
    records_bundle: dict[str, Any] = {}
    exported_files: list[Path] = []
    exported_pairs: list[tuple[Path, dict[str, Any]]] = []
    snapshot_count = 0
    skipped_snapshots = 0

    for p in files:
        rec = cti_assess.load_record(p)
        if active_only and rec.get("status") in cti_assess.INACTIVE_STATUSES:
            continue
        exported_files.append(p)
        exported_pairs.append((p, rec))
        aid = str(rec["assessment_id"])
        ver = int(rec.get("version", 1))
        key = f"{aid}@v{ver}"
        l0_entry = cti_assess.build_l0_entry(rec, p, base_dir=base_dir)
        q_text = (rec.get("claim") or {}).get("question")
        if isinstance(q_text, str) and q_text.strip():
            l0_entry["question"] = q_text.strip()
        if is_blind_only:
            l0_entry = _scrub_l0_for_blind_export(l0_entry)
        elif is_consumer_only:
            l0_entry = _scrub_l0_for_consumer_export(l0_entry)
        l0_entries.append(l0_entry)
        views_map: dict[str, Any] = {}
        for vname in allowed_views:
            views_map[vname] = build_ui_assessment_payload(
                rec, p, view=vname, base_dir=base_dir, schema_path=schema_path
            )
        snaps: dict[str, Any] = {}
        if include_snapshots:
            for ev in rec.get("evidence") or []:
                if isinstance(ev, dict) and (ev.get("snapshot_ref") or ev.get("workpaper_ref")):
                    ev_id = str(ev["id"])
                    try:
                        snap_obj = _hydrate_single_snapshot(
                            rec, p, ev_id, max_snapshot_bytes=max_snapshot_bytes
                        )
                        if snap_obj.get("requires_override"):
                            skipped_snapshots += 1
                            continue
                        snaps[ev_id] = snap_obj
                        snapshot_count += 1
                    except (FileNotFoundError, ValueError, OSError):
                        skipped_snapshots += 1
        item_entry: dict[str, Any] = {"views": views_map}
        if include_snapshots:
            item_entry["snapshots"] = snaps
        records_bundle[key] = item_entry

    tlp_warning = _detect_tlp_warning(exported_files, records=exported_pairs)

    is_dir = target_path.is_dir()
    if is_dir and not is_blind_only and not is_consumer_only:
        graph = build_workspace_graph(base_dir, active_only=active_only, records=exported_pairs)
        calibration = cti_assess.compute_calibration(base_dir, active_only=active_only, records=exported_pairs)
        calibration_active = cti_assess.compute_calibration(base_dir, active_only=True, records=exported_pairs)
    else:
        graph = {"nodes": [], "edges": [], "width": 920, "height": 380}
        calibration = {}
        calibration_active = {}

    default_view = allowed_views[0] if (is_blind_only or is_consumer_only) else "full"
    boot_config = {
        "mode": "static",
        "read_only": True,
        "protected_dir": _is_protected_reference_dir(base_dir),
        "workspace_label": target_path.name or str(target_path),
        "include_snapshots": include_snapshots,
        "is_single_file": not is_dir,
        "allowed_views": list(allowed_views),
        "default_view": default_view,
        "tlp_warning": tlp_warning,
        "csrf_token": "",
    }
    static_bundle = {
        "workspace": {
            "items": l0_entries,
            "total_indexed": len(l0_entries),
            "match_count": len(l0_entries),
            "graph": graph,
            "calibration": calibration,
            "calibration_active": calibration_active,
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
        "skipped_snapshots": skipped_snapshots,
        "bytes": len(html.encode("utf-8")),
        "tlp_warning": tlp_warning,
        "views": list(allowed_views),
        "output": str(output_path) if output_path else None,
    }
    return html, stats


def _make_handler(ctx: dict[str, Any]) -> type[http.server.BaseHTTPRequestHandler]:
    directory: Path = ctx["directory"]
    schema_path: Path = ctx["schema_path"]
    csrf_token: str = ctx["csrf_token"]
    write_lock: threading.Lock = ctx["write_lock"]
    read_only: bool = ctx["read_only"]
    protected_dir: bool = ctx["protected_dir"]
    allowed_hosts: set[str] = ctx["allowed_hosts"]

    class AshlarHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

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
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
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

        def _validate_request_origin(self) -> bool:
            raw_host = self.headers.get("Host") or ""
            host_only = _normalize_host_header(raw_host)
            if host_only and host_only not in allowed_hosts:
                self._send_json(421, {"error": "Untrusted Host header."})
                return False
            sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sfs == "cross-site":
                self._send_json(403, {"error": "Cross-site request blocked."})
                return False
            origin = (self.headers.get("Origin") or "").strip()
            if origin and origin.lower() != "null":
                parsed_origin = urllib.parse.urlparse(origin)
                o_host = (parsed_origin.hostname or "").lower()
                if o_host not in allowed_hosts:
                    self._send_json(403, {"error": "Cross-origin request blocked."})
                    return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
            if "chunked" in te:
                raise ValueError("Chunked transfer encoding is not supported.")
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

        def _require_writable(self, target_path: Path | None = None) -> bool:
            if read_only:
                hint = (
                    " (reference directory protected; pass --allow-writes to override)"
                    if protected_dir
                    else ""
                )
                self._send_json(403, {"error": f"Server is running in read-only mode{hint}."})
                return False
            if target_path is not None:
                p_res = target_path.resolve()
                if not p_res.is_relative_to(directory.resolve()):
                    self._send_json(403, {"error": "Refusing write outside workspace directory."})
                    return False
                if _is_protected_reference_dir(p_res.parent):
                    self._send_json(403, {"error": "Refusing write inside protected reference directory."})
                    return False
            return True

        def _parse_version_param(self, raw_val: Any) -> int | None:
            if raw_val is None or raw_val == "":
                return None
            if isinstance(raw_val, bool):
                raise ValueError("version parameter must be a positive integer.")
            val = int(raw_val)
            if val < 1:
                raise ValueError("version parameter must be >= 1.")
            return val

        def _invalidate_cache(self) -> None:
            ctx["id_cache"] = None

        def _find_cached(self, aid: str, ver: int | None) -> tuple[Path, dict[str, Any]]:
            return _find_assessment_file(directory, aid, ver, cache=ctx.get("id_cache"))

        def do_GET(self) -> None:
            if not self._validate_request_origin():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            try:
                if path == "/" or path == "/index.html":
                    nonce = secrets.token_urlsafe(16)
                    boot = {
                        "mode": "live",
                        "read_only": read_only,
                        "protected_dir": protected_dir,
                        "workspace_label": directory.name or str(directory),
                        "include_snapshots": True,
                        "is_single_file": False,
                        "allowed_views": ["strict-blind", "light-blind", "full", "consumer"],
                        "default_view": "full",
                        "tlp_warning": None,
                        "csrf_token": csrf_token,
                    }
                    html = _render_spa_html(boot, csp_nonce=nonce).encode("utf-8")
                    self._send_bytes(
                        200,
                        html,
                        "text/html; charset=utf-8",
                        {
                            "Content-Security-Policy": (
                                f"default-src 'self'; script-src 'nonce-{nonce}'; "
                                "style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
                            )
                        },
                    )
                    return

                if path == "/api/workspace":
                    graph_active_only = ((qs.get("active_only") or ["false"])[0]).lower() == "true"
                    records = _load_workspace_records(directory)
                    ctx["id_cache"] = _build_id_cache(records, directory)
                    records_by_rel = {_rel_display_path(p, directory): rec for p, rec in records}
                    qry = cti_assess.query_index(directory, refresh=False, limit=1000)
                    qry["items"] = _enrich_l0_with_questions(
                        qry.get("items") or [], directory, records_by_rel=records_by_rel
                    )
                    graph = build_workspace_graph(directory, active_only=graph_active_only, records=records)
                    cal = cti_assess.compute_calibration(directory, active_only=False, records=records)
                    cal_active = cti_assess.compute_calibration(directory, active_only=True, records=records)
                    self._send_json(
                        200,
                        {
                            **qry,
                            "graph": graph,
                            "calibration": cal,
                            "calibration_active": cal_active,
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
                    ver = self._parse_version_param(qs.get("version", [""])[0])
                    allow_unver = ((qs.get("allow_unverified") or ["false"])[0]).lower() == "true"
                    p, rec = self._find_cached(aid, ver)
                    snap = _hydrate_single_snapshot(rec, p, ev_id, allow_unverified=allow_unver)
                    status_code = 409 if snap.get("requires_override") else 200
                    self._send_json(status_code, snap)
                    return

                m_stix = re.fullmatch(r"/api/assessments/([^/]+)/stix", path)
                if m_stix:
                    aid = urllib.parse.unquote(m_stix.group(1))
                    ver = self._parse_version_param(qs.get("version", [""])[0])
                    p, rec = self._find_cached(aid, ver)
                    bundle = cti_assess.export_stix_bundle(p)
                    safe_stem = _sanitize_download_stem(aid)
                    fname = f"{safe_stem}-v{int(rec.get('version', 1))}.stix.json"
                    self._send_json(
                        200,
                        bundle,
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                    return

                m_asm = re.fullmatch(r"/api/assessments/([^/]+)", path)
                if m_asm:
                    aid = urllib.parse.unquote(m_asm.group(1))
                    ver = self._parse_version_param(qs.get("version", [""])[0])
                    p, rec = self._find_cached(aid, ver)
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
                print(f"Ashlar GET error on {path}: {exc}", file=sys.stderr)
                self._send_json(500, {"error": "Internal server error."})

        def do_POST(self) -> None:
            if not self._validate_request_origin():
                return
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
                            self._invalidate_cache()
                    self._send_json(200, res)
                    return

                if path == "/api/provenance/batch":
                    raw_targets = body.get("targets")
                    if not isinstance(raw_targets, list) or not raw_targets or len(raw_targets) > 500:
                        self._send_json(400, {"error": "targets must be a non-empty list of up to 500 assessment references."})
                        return
                    parsed_targets: list[tuple[str, int | None]] = []
                    for t in raw_targets:
                        if not isinstance(t, dict) or not str(t.get("assessment_id") or "").strip():
                            self._send_json(400, {"error": "Each target must be an object with a non-empty 'assessment_id'."})
                            return
                        t_aid = str(t["assessment_id"]).strip()
                        t_ver = self._parse_version_param(t.get("version"))
                        parsed_targets.append((t_aid, t_ver))

                    clear_model = bool(body.get("clear_model", False))
                    force = bool(body.get("force", False))
                    dry_run = bool(body.get("dry_run", False))
                    b_model = str(body.get("model")).strip() if body.get("model") is not None else None
                    b_effort = str(body.get("reasoning_effort")).strip() if body.get("reasoning_effort") is not None else None
                    b_msrc = str(body.get("model_source")).strip() if body.get("model_source") is not None else None
                    b_emode = str(body.get("execution_mode")).strip() if body.get("execution_mode") is not None else None
                    b_agent = str(body.get("agent_id")).strip() if body.get("agent_id") is not None else None
                    b_model = b_model or None
                    b_effort = b_effort or None
                    b_msrc = b_msrc or None
                    b_emode = b_emode or None
                    b_agent = b_agent or None

                    if clear_model and (b_model is not None or b_effort is not None):
                        self._send_json(400, {"error": "clear_model cannot be combined with model or reasoning_effort."})
                        return
                    if not clear_model and all(v is None for v in (b_model, b_effort, b_msrc, b_emode, b_agent)):
                        self._send_json(400, {"error": "Provide at least one provenance field to stamp, or set clear_model=true."})
                        return

                    with write_lock:
                        resolved_paths: list[Path] = []
                        seen_paths: set[Path] = set()
                        for t_aid, t_ver in parsed_targets:
                            p_t, _rec_t = self._find_cached(t_aid, t_ver)
                            p_res = p_t.resolve()
                            if p_res in seen_paths:
                                continue
                            if not self._require_writable(p_res):
                                return
                            seen_paths.add(p_res)
                            resolved_paths.append(p_res)

                        res = cti_assess.stamp_provenance_batch(
                            resolved_paths,
                            model=b_model,
                            reasoning_effort=b_effort,
                            model_source=b_msrc,
                            execution_mode=b_emode,
                            agent_id=b_agent,
                            from_env=False,
                            clear_model=clear_model,
                            force=force,
                            dry_run=dry_run,
                            schema_path=schema_path,
                        )
                        if not dry_run and any(u.get("saved") for u in res.get("updated") or []):
                            _refresh_index(directory)
                            self._invalidate_cache()
                    code = 422 if (res.get("failed") and not res.get("updated")) else 200
                    self._send_json(code, res)
                    return

                m_action = re.fullmatch(
                    r"/api/assessments/([^/]+)/(start-review|review|recalc-ach|supersede|resolve|stamp-provenance)",
                    path,
                )
                if not m_action:
                    self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})
                    return

                aid = urllib.parse.unquote(m_action.group(1))
                action = m_action.group(2)
                ver = self._parse_version_param(body.get("version"))

                with write_lock:
                    p, rec = self._find_cached(aid, ver)
                    if not self._require_writable(p):
                        return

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
                            self._invalidate_cache()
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
                            self._invalidate_cache()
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
                            self._invalidate_cache()
                        self._send_json(200, {"result": res, "errors": [], "warnings": []})
                        return

                    if action == "supersede":
                        old_ver = int(rec.get("version", 1))
                        new_ver = old_ver + 1
                        out_name = body.get("out_filename")
                        if out_name:
                            out_name_str = str(out_name).strip()
                            if not _is_safe_out_filename(out_name_str):
                                self._send_json(
                                    400,
                                    {"error": "out_filename must be a simple, non-reserved .json filename without path separators."},
                                )
                                return
                        else:
                            base_stem = re.sub(r"-v\d+$", "", p.stem)
                            out_name_str = f"{base_stem}-v{new_ver}.json"
                            if not _is_safe_out_filename(out_name_str):
                                out_name_str = f"assessment-v{new_ver}.json"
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
                            model=body.get("model") or None,
                            reasoning_effort=body.get("reasoning_effort") or None,
                            model_source=body.get("model_source") or None,
                            execution_mode=body.get("execution_mode") or None,
                            keep_model_provenance=bool(body.get("keep_model_provenance", False)),
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                            self._invalidate_cache()
                        code = 422 if errs else 200
                        self._send_json(code, {"summary": summary, "errors": errs, "warnings": warns})
                        return

                    if action == "stamp-provenance":
                        summary, errs, warns = cti_assess.stamp_provenance_record(
                            p,
                            model=body.get("model"),
                            reasoning_effort=body.get("reasoning_effort"),
                            model_source=body.get("model_source"),
                            execution_mode=body.get("execution_mode"),
                            agent_id=body.get("agent_id"),
                            from_env=bool(body.get("from_env", False)),
                            clear_model=bool(body.get("clear_model", False)),
                            force=bool(body.get("force", False)),
                            if_updated_at=body.get("if_updated_at"),
                            dry_run=bool(body.get("dry_run", False)),
                            schema_path=schema_path,
                        )
                        if summary.get("saved"):
                            _refresh_index(directory)
                            self._invalidate_cache()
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
                            self._invalidate_cache()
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
                print(f"Ashlar POST error on {path}: {exc}", file=sys.stderr)
                self._send_json(500, {"error": "Internal server error."})

        def _handle_ach_preview(self, body: dict[str, Any]) -> None:
            overrides = body.get("overrides") or []
            if not isinstance(overrides, list) or len(overrides) > MAX_PREVIEW_ROWS * MAX_PREVIEW_HYPOTHESES:
                self._send_json(400, {"error": "Invalid or oversized overrides list."})
                return
            if body.get("assessment_id"):
                aid = str(body["assessment_id"])
                ver = self._parse_version_param(body.get("version"))
                p, rec = self._find_cached(aid, ver)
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
                raw_hyps = body.get("hypotheses") or []
                raw_rows = body.get("rows") or []
                if (
                    not isinstance(raw_hyps, list)
                    or not isinstance(raw_rows, list)
                    or len(raw_hyps) > MAX_PREVIEW_HYPOTHESES
                    or len(raw_rows) > MAX_PREVIEW_ROWS
                    or not all(isinstance(h, dict) for h in raw_hyps)
                    or not all(isinstance(r, dict) for r in raw_rows)
                ):
                    self._send_json(
                        400,
                        {"error": f"Preview requires list-of-object hypotheses (max {MAX_PREVIEW_HYPOTHESES}) and rows (max {MAX_PREVIEW_ROWS})."},
                    )
                    return
                hyps = copy.deepcopy(raw_hyps)
                rows = copy.deepcopy(raw_rows)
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


class _AshlarHTTPServer(http.server.ThreadingHTTPServer):
    # On Windows, SO_REUSEADDR allows silently binding an actively listening port,
    # causing an older server instance to keep serving requests.
    allow_reuse_address = sys.platform != "win32"


def create_server(
    directory: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    read_only: bool = False,
    allow_writes: bool = False,
    allow_non_loopback: bool = False,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> tuple[http.server.ThreadingHTTPServer, dict[str, Any]]:
    """Create a configured ThreadingHTTPServer bound to host:port and return (server, context)."""
    if not _is_loopback_host(host) and not allow_non_loopback:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}' without allow_non_loopback=True (--allow-non-loopback)."
        )
    dir_resolved = directory.resolve()
    if not dir_resolved.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: '{directory}'.")
    protected = _is_protected_reference_dir(dir_resolved)
    effective_ro = bool(read_only or (protected and not allow_writes))
    allowed_hosts = {"127.0.0.1", "localhost", "::1"}
    norm_host = _normalize_host_header(host)
    if norm_host:
        allowed_hosts.add(norm_host)
    ctx: dict[str, Any] = {
        "directory": dir_resolved,
        "schema_path": schema_path.resolve(),
        "csrf_token": secrets.token_urlsafe(24),
        "write_lock": threading.Lock(),
        "read_only": effective_ro,
        "protected_dir": protected,
        "allowed_hosts": allowed_hosts,
        "id_cache": None,
    }
    handler_cls = _make_handler(ctx)
    server = _AshlarHTTPServer((host, port), handler_cls)
    return server, ctx


def serve_workspace(
    directory: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    read_only: bool = False,
    allow_writes: bool = False,
    open_browser: bool = False,
    allow_non_loopback: bool = False,
    schema_path: Path = cti_assess.DEFAULT_SCHEMA_PATH,
) -> int:
    """Run the localhost Ashlar Web UI server until interrupted."""
    if not _is_loopback_host(host) and allow_non_loopback:
        print(
            f"WARNING: Binding Ashlar Workbench to non-loopback host '{host}' exposes unauthenticated CTI data on the network!",
            file=sys.stderr,
        )
    server, ctx = create_server(
        directory,
        host=host,
        port=port,
        read_only=read_only,
        allow_writes=allow_writes,
        allow_non_loopback=allow_non_loopback,
        schema_path=schema_path,
    )
    raw_host, bound_port = server.server_address[:2]
    bound_host = raw_host.decode("utf-8", errors="replace") if isinstance(raw_host, (bytes, bytearray)) else str(raw_host)
    url = f"http://{bound_host}:{bound_port}/"
    mode_desc = "READ-ONLY" if ctx["read_only"] else "LIVE READ/WRITE"
    if ctx["protected_dir"] and ctx["read_only"]:
        mode_desc += " (reference suite auto-protected)"
    print(f"Ashlar Workbench listening at {url} [{mode_desc}] - dir: {ctx['directory']}", file=sys.stderr)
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
__ASHLAR_META_CSP__
<title>Ashlar - CTI Review Workbench</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg%20xmlns%3D'http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg'%20viewBox%3D'0%200%2024%2024'%20fill%3D'none'%20stroke-width%3D'1.75'%20stroke-linecap%3D'butt'%20stroke-linejoin%3D'miter'%20stroke-miterlimit%3D'3'%3E%3Cstyle%3Eg%7Bstroke%3A%23111827%7D%40media(prefers-color-scheme%3Adark)%7Bg%7Bstroke%3A%23f3f4f6%7D%7D%3C%2Fstyle%3E%3Cg%3E%3Cpolygon%20points%3D'3%2C8.5%2017%2C2.5%2021%2C4.5%2021%2C15%207%2C21%203%2C19'%2F%3E%3Cpolyline%20points%3D'3%2C8.5%207%2C10.5%2021%2C4.5'%2F%3E%3Cline%20x1%3D'7'%20y1%3D'10.5'%20x2%3D'7'%20y2%3D'21'%2F%3E%3Cpolyline%20points%3D'3%2C12%207%2C14%2021%2C8'%2F%3E%3Cpolyline%20points%3D'3%2C15.5%207%2C17.5%2021%2C11.5'%2F%3E%3Cpolyline%20points%3D'10%2C5.5%2014%2C7.5%2014%2C11'%2F%3E%3Cline%20x1%3D'10.5'%20y1%3D'12.5'%20x2%3D'10.5'%20y2%3D'16'%2F%3E%3Cline%20x1%3D'17.5'%20y1%3D'9.5'%20x2%3D'17.5'%20y2%3D'13'%2F%3E%3Cline%20x1%3D'14'%20y1%3D'14.5'%20x2%3D'14'%20y2%3D'18'%2F%3E%3C%2Fg%3E%3C%2Fsvg%3E" />
<style>
  :root {
    --bg: #f6f7f9;
    --card: #ffffff;
    --card-hover: #f3f5f8;
    --sidebar: #eef1f5;
    --fg: #181c24;
    --muted: #556072;
    --border: #d0d7e2;
    --control-border: #808b9d;
    --primary: #1a54e8;
    --primary-text: #1544c4;
    --primary-fg: #ffffff;
    --secondary: #e8ecf2;
    --secondary-hover: #dae0ea;
    --success: #146c45;
    --warning: #8f4704;
    --warning-bg: #fff8ee;
    --error: #b42323;
    --error-bg: #fef2f2;
    --info-bg: #eff4ff;
    --chart-1: #0c6a82;
    --chart-3: #6d28d9;
    --code-fg: #1e293b;
    --topbar-h: 53px;
    --sticky-h: 58px;
  }
  [data-theme="dark"] {
    --bg: #0f131a;
    --card: #161b24;
    --card-hover: #1d2430;
    --sidebar: #12161e;
    --fg: #e7ecf3;
    --muted: #9aa7bc;
    --border: #2c3544;
    --control-border: #5c687c;
    --primary: #528bff;
    --primary-text: #79a7ff;
    --primary-fg: #0b1020;
    --secondary: #222938;
    --secondary-hover: #2c3649;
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
  .tabular { font-variant-numeric: tabular-nums; }
  .hidden { display: none !important; }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
  }
  .skip-link {
    position: fixed; left: 8px; top: -60px; z-index: 100;
    padding: 8px 14px; background: var(--primary); color: var(--primary-fg);
    border-radius: 6px; font-weight: 600; text-decoration: none;
  }
  .skip-link:focus { top: 8px; }

  button, select, input, textarea {
    font-family: inherit; font-size: 13px; color: var(--fg);
    background: var(--card); border: 1px solid var(--control-border);
    border-radius: 6px; padding: 6px 10px;
  }
  button { cursor: pointer; }
  button:hover:not(:disabled):not([aria-disabled="true"]) { background: var(--card-hover); }
  button:disabled, button[aria-disabled="true"] { opacity: 0.5; cursor: not-allowed; }
  input:disabled, select:disabled, textarea:disabled { opacity: 0.65; cursor: not-allowed; background: var(--sidebar); }
  button.primary { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); font-weight: 600; }
  button.primary:hover:not(:disabled):not([aria-disabled="true"]) { filter: brightness(1.06); background: var(--primary); }
  button.secondary { background: var(--secondary); border-color: var(--border); }
  button.secondary:hover:not(:disabled):not([aria-disabled="true"]) { background: var(--secondary-hover); }
  button.ghost { background: transparent; border-color: transparent; }
  button.ghost:hover:not(:disabled):not([aria-disabled="true"]) { background: var(--secondary); }
  button.warn { border-color: var(--warning); color: var(--warning); background: transparent; }
  button.warn:hover:not(:disabled):not([aria-disabled="true"]) { background: var(--warning-bg); }
  button.danger { border-color: var(--error); color: var(--error); background: transparent; }
  button.danger:hover:not(:disabled):not([aria-disabled="true"]) { background: var(--error-bg); }

  :is(button, a, summary, input, select, textarea, [tabindex="0"], [role="button"]):focus-visible {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
  }
  button.primary:focus-visible { outline-color: var(--fg); }
  .node-g:focus-visible rect { stroke: var(--primary); stroke-width: 3; }

  textarea { resize: vertical; }
  .app { min-height: 100vh; display: flex; flex-direction: column; }

  /* TLP Banner */
  .tlp-banner {
    background: var(--error-bg); color: var(--error);
    border-bottom: 1.5px solid var(--error);
    padding: 8px 18px; font-size: 12.5px; font-weight: 600;
  }

  /* Topbar */
  header.topbar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px;
    padding: 10px 18px; background: var(--card); border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 40;
  }
  .topbar-left, .topbar-right { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .tablist { display: flex; align-items: center; gap: 6px; }
  .row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .between { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
  .pill {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 999px; font-size: 12px; line-height: 1.3;
    border: 1px solid var(--border); background: var(--secondary); color: var(--muted);
    white-space: nowrap; max-width: 100%;
  }
  .pill.trunc { display: inline-block; overflow: hidden; text-overflow: ellipsis; vertical-align: middle; }
  .pill.ok { border-color: var(--success); color: var(--success); background: transparent; }
  .pill.warn { border-color: var(--warning); color: var(--warning); background: var(--warning-bg); }
  .pill.err { border-color: var(--error); color: var(--error); background: var(--error-bg); }
  .pill.pri { border-color: var(--primary); color: var(--primary-text); background: var(--info-bg); }
  .pill-wrap { white-space: normal; overflow-wrap: anywhere; border-radius: 8px; }

  /* More Menu */
  .menu-wrap { position: relative; }
  .menu-pop {
    position: absolute; right: 0; top: calc(100% + 6px);
    min-width: 260px; max-width: 92vw; background: var(--card); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px; box-shadow: 0 12px 30px rgba(0,0,0,0.2); z-index: 60;
  }
  .menu-pop button {
    width: 100%; text-align: left; border: none; background: transparent;
    padding: 7px 10px; border-radius: 5px; display: block; font-size: 13px;
  }
  .menu-pop button:hover:not(:disabled), .menu-pop button:focus-visible { background: var(--secondary); outline-offset: -2px; }
  .menu-sep { height: 1px; background: var(--border); margin: 5px 4px; }
  .menu-label { font-size: 11.5px; color: var(--muted); padding: 4px 10px 2px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }

  /* Layout */
  .workspace { flex: 1; display: flex; min-height: 0; }
  aside.rail {
    width: 268px; flex-shrink: 0; background: var(--sidebar); border-right: 1px solid var(--border);
    display: flex; flex-direction: column;
    max-height: calc(100vh - var(--topbar-h)); position: sticky; top: var(--topbar-h);
  }
  aside.rail.collapsed { display: none; }
  .rail-head { padding: 10px 12px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 7px; }
  .filter-stack { display: flex; flex-direction: column; gap: 6px; padding-top: 4px; }
  .archive-list { flex: 1; overflow-y: auto; padding-bottom: 84px; }
  .queue-item {
    width: 100%; text-align: left; border: none; border-bottom: 1px solid var(--border);
    border-radius: 0; background: transparent; padding: 10px 12px; display: block;
  }
  .queue-item:hover { background: var(--card); }
  .queue-item.active { background: var(--card); border-left: 3.5px solid var(--primary); padding-left: 8.5px; }
  .queue-item.inactive { opacity: 0.72; }
  .clamp2 {
    display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical;
    overflow: hidden;
  }

  main.content {
    flex: 1; min-width: 0; width: 100%;
    max-width: 900px; margin: 0 auto;
    padding: 20px 24px 116px 24px;
  }
  main.content.wide { max-width: 1180px; }

  /* Cards & Hierarchy */
  .step-banner {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 16px;
    border: 1px solid var(--border); background: var(--info-bg);
  }
  .step-banner.warn { background: var(--warning-bg); border-color: var(--warning); }
  .step-banner.err { background: var(--error-bg); border-color: var(--error); }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 18px 20px; margin-bottom: 16px;
  }
  .card.accent { border-color: var(--primary); border-width: 1.5px; }
  .card.warn { border-color: var(--warning); background: var(--warning-bg); }
  .card.err { border-color: var(--error); background: var(--error-bg); }
  .step-kicker {
    font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
    color: var(--primary-text); margin: 0 0 4px 0;
  }
  .question-title { font-size: 18px; font-weight: 600; line-height: 1.38; margin: 0 0 8px 0; overflow-wrap: anywhere; }
  .page-title { font-size: 20px; font-weight: 700; margin: 0; }
  .card-divider { border-top: 1px solid var(--border); margin-top: 12px; padding-top: 12px; }
  .meta-head {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 6px 10px; margin-bottom: 12px; font-size: 12.5px;
  }
  .subbox { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 11px 13px; overflow-wrap: anywhere; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 16px; }

  /* Evidence items */
  .ev-item {
    display: flex; gap: 10px; align-items: flex-start;
    padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px;
    background: var(--bg); margin-bottom: 8px; transition: background 0.2s ease, border-color 0.2s ease;
  }
  .ev-item.checked { border-color: var(--primary); }
  .ev-item.flash { background: var(--info-bg); border-color: var(--primary); }
  .ev-item input[type="checkbox"] { width: 16px; height: 16px; margin-top: 2px; cursor: pointer; flex-shrink: 0; accent-color: var(--primary); }
  .ev-body { flex: 1; min-width: 0; overflow-wrap: anywhere; }

  /* Compact inline verification pickers inside Weigh-In */
  .vpick-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .vpick-chip {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px; font-size: 12px;
    background: var(--card); border: 1px solid var(--control-border); color: var(--fg);
  }
  .vpick-chip.checked {
    border-color: var(--primary); background: var(--info-bg);
    color: var(--primary-text); font-weight: 600;
  }
  .vpick-chip.warn-req:not(.checked) {
    border-color: var(--warning); background: var(--warning-bg); color: var(--warning);
  }

  /* Inline lightweight disclosures */
  details.inline-more { margin-top: 6px; }
  details.inline-more > summary {
    cursor: pointer; list-style: none; font-size: 12px; color: var(--primary-text);
    display: inline-flex; align-items: center; gap: 4px; user-select: none;
  }
  details.inline-more > summary::-webkit-details-marker { display: none; }
  details.inline-more > summary::before { content: "▸"; font-size: 11px; transition: transform 0.15s ease; }
  details.inline-more[open] > summary::before { transform: rotate(90deg); }
  details.inline-more > .inline-more-body { margin-top: 6px; padding-left: 10px; border-left: 2px solid var(--border); }

  /* Nested sub-drawers inside Analysis / Audit */
  details.sub-drawer {
    border: 1px solid var(--border); border-radius: 8px; background: var(--bg);
    margin-bottom: 8px; overflow: hidden;
  }
  details.sub-drawer:last-child { margin-bottom: 0; }
  details.sub-drawer > summary {
    padding: 9px 12px; cursor: pointer; list-style: none;
    display: flex; flex-wrap: nowrap; align-items: center; gap: 8px;
    font-weight: 600; font-size: 12.5px; user-select: none;
  }
  details.sub-drawer > summary::-webkit-details-marker { display: none; }
  details.sub-drawer > summary::before { content: "▸"; display: inline-block; flex-shrink: 0; color: var(--muted); transition: transform 0.15s ease; }
  details.sub-drawer[open] > summary::before { transform: rotate(90deg); }
  details.sub-drawer > summary .sum-left { flex: 1; min-width: 0; text-align: left; }
  details.sub-drawer > summary .sum-right { flex-shrink: 0; display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; font-weight: 400; color: var(--muted); font-size: 12px; }
  details.sub-drawer[open] > summary { border-bottom: 1px solid var(--border); background: var(--card); }
  details.sub-drawer > .drawer-body { padding: 12px; background: var(--card); }

  /* Drawers (<details>) */
  details.drawer {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    margin-bottom: 12px; overflow: hidden;
  }
  details.drawer > summary {
    padding: 12px 16px; cursor: pointer; list-style: none;
    display: flex; flex-wrap: nowrap; align-items: center; gap: 8px;
    font-weight: 600; font-size: 13px; user-select: none;
  }
  details.drawer > summary::-webkit-details-marker { display: none; }
  details.drawer > summary::before {
    content: "▸"; display: inline-block; flex-shrink: 0; color: var(--muted); transition: transform 0.15s ease;
  }
  details.drawer[open] > summary::before { transform: rotate(90deg); }
  details.drawer > summary .sum-left {
    flex: 1; min-width: 0; text-align: left; overflow-wrap: anywhere;
    font-size: 13px; font-weight: 600; margin: 0;
  }
  details.drawer > summary .sum-right { flex-shrink: 0; display: flex; flex-wrap: wrap; gap: 4px; justify-content: flex-end; }
  details.drawer[open] > summary { border-bottom: 1px solid var(--border); background: var(--bg); }
  .drawer-body { padding: 14px 16px; }

  /* Tables inside drawers & views */
  .tbl-wrap { overflow-x: auto; border-radius: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; white-space: nowrap; }
  tbody tr:hover { background: var(--card-hover); }
  table.ach-tbl select { padding: 3px 5px; font-size: 12px; min-width: 54px; }
  table.ach-tbl th.col-reason, table.ach-tbl td.col-reason { min-width: 220px; }
  table.ach-tbl th.sticky-col, table.ach-tbl td.sticky-col {
    position: sticky; left: 0; z-index: 2; background: var(--card);
    border-right: 1px solid var(--border);
  }
  table.ach-tbl tbody tr:hover td.sticky-col { background: var(--card-hover); }

  /* Disposition pills */
  .disp-group { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0 12px; }
  .disp-btn {
    padding: 7px 14px; border-radius: 999px; font-weight: 600; font-size: 13px;
    background: var(--bg); border: 1.5px solid var(--control-border);
  }
  .disp-btn.active { background: var(--primary); color: var(--primary-fg); border-color: var(--primary); }

  /* Citations & Claim */
  blockquote.claim {
    margin: 6px 0 10px; padding: 10px 14px; border-left: 4px solid var(--primary);
    background: var(--bg); font-size: 15px; font-weight: 600; border-radius: 0 6px 6px 0;
    overflow-wrap: anywhere;
  }
  .cite-btn {
    padding: 0 5px; margin: 0 1px; font-size: 11.5px; border-radius: 4px;
    background: var(--card); color: var(--primary-text); border: 1px solid var(--border);
  }
  .cite-btn:hover { background: var(--info-bg); }
  .field { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
  .field label, .field-label { font-weight: 600; font-size: 12px; color: var(--muted); }
  .errbox { padding: 10px 12px; border: 1px solid var(--error); border-radius: 6px; background: var(--error-bg); color: var(--error); font-size: 13px; margin-top: 10px; white-space: pre-wrap; }
  .warnbox { padding: 10px 12px; border: 1px solid var(--warning); border-radius: 6px; background: var(--warning-bg); color: var(--warning); font-size: 12.5px; margin-top: 10px; overflow-wrap: anywhere; }
  .okbox { padding: 10px 12px; border: 1px solid var(--success); border-radius: 6px; background: var(--info-bg); color: var(--success); font-size: 12.5px; margin-top: 10px; overflow-wrap: anywhere; }

  /* Option cards for Step 3 blind choice */
  .opt-list { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
  .opt-card {
    width: 100%; text-align: left; padding: 11px 14px;
    border: 1.5px solid var(--border); border-radius: 8px;
    background: var(--bg); display: flex; align-items: flex-start; gap: 10px;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .opt-card:hover { border-color: var(--primary); }
  .opt-card.selected { border-color: var(--primary); background: var(--info-bg); }
  .opt-dot {
    width: 18px; height: 18px; border-radius: 999px; flex-shrink: 0; margin-top: 1px;
    border: 1.5px solid var(--muted); display: flex; align-items: center; justify-content: center;
    font-size: 11.5px; font-weight: 700; color: var(--primary-fg);
  }
  .opt-card.selected .opt-dot { border-color: var(--primary); background: var(--primary); }

  /* Sticky Bottom Action Bar */
  .sticky-bar {
    position: fixed; bottom: 0; left: 0; right: 0; z-index: 35;
    background: var(--card); border-top: 1px solid var(--border);
    padding: 9px 18px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px;
    box-shadow: 0 -4px 18px rgba(0,0,0,0.08);
  }
  .chk-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; font-size: 12px; color: var(--muted); }
  .chk-item.done { color: var(--success); font-weight: 600; }
  .chk-btn {
    background: transparent; border: none; padding: 2px 4px;
    font-size: 12px; color: inherit; border-radius: 4px;
  }
  .chk-btn:hover { background: var(--secondary); text-decoration: underline; }

  /* Graph & Legend Swatches */
  .graph-wrap {
    overflow: auto; max-height: 64vh; border: 1px solid var(--border);
    border-radius: 8px; background: var(--bg); padding: 8px;
  }
  .graph-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .graph-legend { margin-top: 10px; gap: 10px 14px; }
  .inspector-grid { margin-top: 12px; }
  .inspector-item { display: flex; flex-direction: column; gap: 4px; }
  .node-g.is-seed rect:first-of-type { stroke: var(--primary); stroke-width: 2.8; }
  svg text { font-size: 12px; }
  .node-g { cursor: pointer; }
  .node-g:hover rect { stroke-width: 2.5; }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; flex-shrink: 0; }
  .swatch.dot { border-radius: 999px; }
  .swatch.warn { background: var(--warning); }
  .swatch.ok { background: var(--success); }
  .swatch.err { background: var(--error); }
  .swatch.pri { background: var(--primary); }
  .swatch.c3 { background: var(--chart-3); }
  .swatch.c1 { background: var(--chart-1); }

  /* Modal & Toast */
  pre.codebox { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: var(--code-fg); }
  .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,0.58); z-index: 70; display: flex; align-items: center; justify-content: center; padding: 16px; }
  .modal { background: var(--card); border: 1px solid var(--border); border-radius: 10px; width: 100%; max-width: 780px; max-height: 86vh; display: flex; flex-direction: column; overflow: hidden; }
  .modal-head { padding: 12px 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .modal-body { padding: 16px; overflow-y: auto; background: var(--bg); flex: 1; }
  .toast {
    position: fixed; bottom: calc(var(--sticky-h) + 12px); right: 16px; left: 16px;
    margin-left: auto; z-index: 80; max-width: 440px; padding: 10px 14px;
    border-radius: 8px; background: var(--card); border: 1.5px solid var(--primary);
    box-shadow: 0 8px 24px rgba(0,0,0,0.22); font-size: 13px;
  }
  .toast.err { border-color: var(--error); }

  /* Responsive */
  @media (max-width: 1240px) {
    aside.rail { width: 248px; }
  }
  @media (max-width: 960px) {
    .workspace { flex-direction: column; }
    aside.rail { width: 100%; max-height: 300px; position: static; border-right: none; border-bottom: 1px solid var(--border); }
    .archive-list { padding-bottom: 12px; }
    main.content { padding: 14px 12px 128px 12px; }
  }
  @media (max-width: 640px) {
    header.topbar { padding: 8px 10px; gap: 6px; }
    .topbar-left { width: 100%; justify-content: space-between; }
    .topbar-right { width: 100%; justify-content: space-between; gap: 6px; }
    .tablist { overflow-x: auto; flex-wrap: nowrap; flex: 1; min-width: 0; padding-bottom: 2px; }
    .tablist button, .topbar-right button, .topbar-left button { padding: 5px 8px; font-size: 12.5px; white-space: nowrap; }
    .sticky-bar { padding: 7px 10px; gap: 6px; }
    .sticky-bar button { padding: 5px 9px; font-size: 12.5px; }
    .card { padding: 14px 14px; }
    .grid2, .grid3 { grid-template-columns: 1fr; }
    details.drawer > summary { flex-wrap: wrap; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; scroll-behavior: auto !important; }
  }
  @media print {
    header.topbar, aside.rail, .sticky-bar, .toast, .modal-bg, .tlp-banner, .no-print, .skip-link { display: none !important; }
    body, .app, main.content { background: #fff !important; color: #000 !important; max-width: none !important; padding: 0 !important; }
    .card, details.drawer, .subbox { break-inside: avoid; border-color: #bbb !important; box-shadow: none !important; }
  }
</style>
</head>
<body>
<a href="#mainContent" class="skip-link">Skip to main content</a>
<div class="app">
  <div id="tlpBanner" class="tlp-banner hidden" role="alert"></div>
  <header class="topbar" id="topbar">
    <div class="topbar-left">
      <div class="row" style="gap:8px; flex-wrap:nowrap;">
        <button id="btnQueue" class="secondary" aria-expanded="true" aria-controls="queueRail" data-action="toggle-queue">Queue</button>
        <span style="display:inline-flex; align-items:center; gap:6px;">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="butt" stroke-linejoin="miter" stroke-miterlimit="3" aria-hidden="true" style="flex-shrink:0;">
            <polygon points="3,8.5 17,2.5 21,4.5 21,15 7,21 3,19" />
            <polyline points="3,8.5 7,10.5 21,4.5" />
            <line x1="7" y1="10.5" x2="7" y2="21" />
            <polyline points="3,12 7,14 21,8" />
            <polyline points="3,15.5 7,17.5 21,11.5" />
            <polyline points="10,5.5 14,7.5 14,11" />
            <line x1="10.5" y1="12.5" x2="10.5" y2="16" />
            <line x1="17.5" y1="9.5" x2="17.5" y2="13" />
            <line x1="14" y1="14.5" x2="14" y2="18" />
          </svg>
          <strong style="font-size:15px; letter-spacing:-0.01em;">Ashlar</strong>
        </span>
      </div>
      <span id="envBadge" class="pill"></span>
    </div>
    <div class="topbar-right">
      <div class="tablist" role="tablist" aria-label="Workbench views">
        <button id="tabWorkbench" role="tab" aria-selected="true" aria-controls="viewWorkbench" class="primary" data-action="tab" data-tab="workbench">Review</button>
        <button id="tabGraph" role="tab" aria-selected="false" aria-controls="viewGraph" tabindex="-1" class="secondary" data-action="tab" data-tab="graph">Graph</button>
        <button id="tabModels" role="tab" aria-selected="false" aria-controls="viewModels" tabindex="-1" class="secondary" data-action="tab" data-tab="models">Models</button>
      </div>
      <div class="menu-wrap">
        <button id="btnMore" class="secondary" aria-haspopup="menu" aria-expanded="false" aria-controls="moreMenu" data-action="toggle-more">More &#8943;</button>
        <div id="moreMenu" class="menu-pop hidden" role="menu" aria-labelledby="btnMore"></div>
      </div>
    </div>
  </header>

  <div class="workspace">
    <aside id="queueRail" class="rail" aria-label="Assessment queue">
      <div class="rail-head">
        <input id="fSearch" type="text" aria-label="Search assessments" placeholder="Search assessments&hellip;" data-input-action="search" />
        <div class="row" style="gap:6px; flex-wrap:nowrap;">
          <select id="fStatus" aria-label="Filter by status" data-change-action="render-archive" style="flex:1; min-width:0;">
            <option value="all">All statuses</option>
            <option value="unreviewed">Waiting for review</option>
            <option value="collection-gap">Needs more evidence</option>
            <option value="approved">Reviewed (approved)</option>
            <option value="needs-review">Needs re-check</option>
            <option value="deferred">Deferred (parked)</option>
            <option value="superseded">Closed / superseded</option>
          </select>
          <button id="btnFilters" class="secondary small" aria-expanded="false" aria-controls="extraFilters" data-action="toggle-filters">Filters</button>
        </div>
        <div id="queueSummaryBar" class="between muted small" style="gap:4px;"></div>
        <div id="extraFilters" class="filter-stack hidden">
          <div class="row" style="gap:6px; flex-wrap:nowrap;">
            <select id="fTier" aria-label="Filter by rigor tier" data-change-action="render-archive" style="flex:1; min-width:0;">
              <option value="all">All rigor levels</option>
              <option value="3">High stakes (Tier 3)</option>
              <option value="2">Standard (Tier 2)</option>
              <option value="1">Quick triage (Tier 1)</option>
            </select>
            <select id="fType" aria-label="Filter by claim type" data-change-action="render-archive" style="flex:1; min-width:0;">
              <option value="all">All types</option>
            </select>
          </div>
          <div class="row" style="gap:6px; flex-wrap:nowrap;">
            <select id="fModel" aria-label="Filter by model" data-change-action="render-archive" style="flex:1; min-width:0;">
              <option value="all">All models</option>
            </select>
            <select id="fEffort" aria-label="Filter by reasoning effort" data-change-action="render-archive" style="flex:1; min-width:0;">
              <option value="all">All efforts</option>
              <option value="__unset__">Unset (null)</option>
              <option value="none">none</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="max">max</option>
            </select>
          </div>
          <div class="row" style="gap:6px;">
            <select id="fSort" aria-label="Sort queue" data-change-action="render-archive" style="flex:1;">
              <option value="urgency">Sort: Needs attention first</option>
              <option value="updated">Sort: Recently updated</option>
              <option value="tier">Sort: Highest tier first</option>
              <option value="id">Sort: Assessment ID</option>
            </select>
            <button class="ghost small" data-action="reset-filters">Reset</button>
          </div>
          <div class="row muted small" style="gap:10px;">
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fFragile" data-change-action="render-archive" /> High-risk assumptions</label>
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fActive" data-change-action="render-archive" /> Active only</label>
            <label class="row" style="gap:4px; cursor:pointer;"><input type="checkbox" id="fOverdue" data-change-action="render-archive" /> Overdue</label>
          </div>
        </div>
      </div>
      <div id="archiveList" class="archive-list"></div>
    </aside>

    <main id="mainContent" class="content" tabindex="-1">
      <section id="viewWorkbench" role="tabpanel" aria-labelledby="tabWorkbench"><div class="card muted">Select an assessment from the queue to start reviewing.</div></section>

      <section id="viewGraph" role="tabpanel" aria-labelledby="tabGraph" class="hidden">
        <div class="card">
          <div class="between" style="margin-bottom:10px; align-items:flex-start;">
            <div style="flex:1; min-width:260px;">
              <h1 class="page-title" style="font-size:17px;">Assessment Connections &amp; Impact Map</h1>
              <div class="muted small" style="margin-top:2px;">Arrows show impact flow (left &rarr; right): if an item on the left changes or is invalidated, items on the right may need re-checking. Click any node to inspect what it relies on and what depends on it.</div>
            </div>
            <div class="row">
              <input id="blastInput" type="text" class="mono" list="blastSuggestions" aria-label="Trace target ID or URI" placeholder="Assessment ID, #A# anchor, or grp:source" style="width:240px;" />
              <datalist id="blastSuggestions"></datalist>
              <button class="primary" data-action="blast-trace">Trace</button>
              <button class="secondary" data-action="blast-clear">Reset</button>
            </div>
          </div>
          <div class="row muted small" style="margin-bottom:10px; gap:10px 14px;">
            <label class="row" style="gap:5px; cursor:pointer;"><input type="checkbox" id="gActiveOnly" data-change-action="graph-opts" /> Active only</label>
            <label class="row" style="gap:5px; cursor:pointer;"><input type="checkbox" id="gShowSources" data-change-action="graph-opts" /> Shared source hubs</label>
            <label class="row" style="gap:5px; cursor:pointer;"><input type="checkbox" id="gShowUnlinked" data-change-action="graph-opts" /> Show standalone</label>
            <label class="row" style="gap:5px; cursor:pointer;"><input type="checkbox" id="gShowAllAssumptions" data-change-action="graph-opts" /> Show all local assumptions</label>
            <label class="row" style="gap:5px; cursor:pointer;"><input type="checkbox" id="gFocusSelected" data-change-action="graph-opts" /> Focus selected</label>
            <div class="row" style="gap:4px;">
              <button class="primary small" aria-pressed="true" data-action="graph-zoom" data-zoom="fit">Fit width</button>
              <button class="secondary small" aria-pressed="false" data-action="graph-zoom" data-zoom="100">100%</button>
            </div>
            <span id="graphMeta" class="muted small"></span>
          </div>
          <div id="graphEmptyNote" class="subbox muted small hidden" style="margin-bottom:10px;"></div>
          <div id="graphWrap" class="graph-wrap" tabindex="0" role="region" aria-label="Scrollable assessment dependency graph">
            <svg id="graphSvg" role="group" aria-label="Assessment dependency and impact graph" viewBox="0 0 920 360" style="width:100%; min-width:680px; height:auto; display:block;"></svg>
          </div>
          <div id="graphStandaloneTray" class="hidden" style="margin-top:10px;"></div>
          <div class="row muted small graph-legend">
            <span class="legend-item"><span class="swatch warn" aria-hidden="true"></span><span style="color:var(--warning);">waiting / needs re-check (dashed)</span></span>
            <span class="legend-item"><span class="swatch ok" aria-hidden="true"></span><span style="color:var(--success);">approved (solid)</span></span>
            <span class="legend-item"><span class="swatch err" aria-hidden="true"></span><span style="color:var(--error);">missing evidence / rejected (double)</span></span>
            <span class="legend-item"><span class="swatch dot c3" aria-hidden="true"></span><span style="color:var(--chart-3);">shared assumption</span></span>
            <span class="legend-item"><span class="swatch dot c1" aria-hidden="true"></span><span style="color:var(--chart-1);">shared source / upstream</span></span>
            <span class="legend-item"><span class="swatch pri" aria-hidden="true"></span><span style="color:var(--primary-text);">selected / downstream impact</span></span>
          </div>
        </div>
        <div id="blastPanel" class="card" role="status" aria-live="polite"></div>
      </section>

      <section id="viewModels" role="tabpanel" aria-labelledby="tabModels" class="hidden"></section>
      <datalist id="modelSuggestions"></datalist>

      <section id="viewGuide" aria-label="How Ashlar CTI Review Works" class="hidden">
        <div class="between" style="margin-bottom:14px;">
          <div>
            <h1 class="page-title">How Ashlar CTI Review Works</h1>
            <div class="muted small">A plain-English guide to transparent triage, optional blind review, source grades, and audit trails.</div>
          </div>
          <button class="primary" data-action="tab" data-tab="workbench">&larr; Back to Review</button>
        </div>

        <div class="card">
          <h2 class="step-kicker">Two ways to work in Ashlar</h2>
          <p style="margin:6px 0 0;"><strong>Default (Read &rarr; Learn &rarr; Weigh In):</strong> Every assessment opens transparently with the AI's verdict, recommended action, reasoning, and sources up front, so you can learn from the analysis and agree or adjust in seconds.<br /><strong>Optional Guided Blind Review:</strong> On critical or contested calls (like key incident attribution), click <strong>Try Blind Review</strong> to collapse the queue, hide the AI's answer first, form your own call, and compare side-by-side.</p>
          <p class="muted small" style="margin:8px 0 0;"><em>Offline snapshot note:</em> Standard single-file exports bundle client-side views for convenience; use <span class="mono">export-html --blind-only</span> or <span class="mono">--consumer-only</span> when strict payload isolation is required.</p>
        </div>

        <div class="grid2" style="margin-bottom:16px;">
          <div class="card" style="margin-bottom:0;">
            <h2 class="step-kicker">Default &middot; Read, learn &amp; weigh in</h2>
            <ol style="margin:8px 0 0 18px; padding:0; display:flex; flex-direction:column; gap:6px;">
              <li><strong>Scan the verdict, warnings &amp; action</strong> at the top of the page.</li>
              <li><strong>Check the evidence &amp; reasoning</strong> via clickable <span class="mono">[E#]</span> chips, scenarios/hypotheses, and key assumptions (KAC).</li>
              <li><strong>Weigh in from the bottom bar:</strong> click <em>Agree (Endorse)</em>, <em>Adjust (Amend)</em>, or <em>Park (Defer)</em>.</li>
            </ol>
          </div>
          <div class="card" style="margin-bottom:0;">
            <h2 class="step-kicker">Optional &middot; Guided Blind Review</h2>
            <ol style="margin:8px 0 0 18px; padding:0; display:flex; flex-direction:column; gap:6px;">
              <li>Click <strong>Try Blind Review</strong> on any unreviewed draft to hide the AI's conclusion (path labels <em>A / B</em> and hypotheses randomize automatically).</li>
              <li>Spot-check at least 1 source, pick the option that fits best (including <em>Insufficient evidence</em> if warranted), and rate how likely <em>that choice</em> is.</li>
              <li>Click <strong>Reveal AI Draft &rarr;</strong> to see an explicit <strong>Aligned / Partially aligned / Divergent</strong> comparison.</li>
            </ol>
          </div>
        </div>

        <div class="card">
          <h2 class="step-kicker">Likelihood vs. Confidence (UK Professional Head of Intelligence Assessment - PHIA)</h2>
          <p style="margin:6px 0 10px;"><strong>Likelihood</strong> measures how probable <em>your chosen option</em> is (0&ndash;100%). <strong>Confidence</strong> measures how strong, corroborated, and independent the evidence is. For example, an event can be <em>Likely</em> with <em>Low confidence</em> if it comes from a single vendor report.</p>
          <div class="tbl-wrap" tabindex="0" role="region" aria-label="UK PHIA likelihood scale table"><table aria-label="UK PHIA likelihood scale">
            <thead><tr><th scope="col">Term (UK PHIA)</th><th scope="col">Approx. range</th><th scope="col">Meaning</th></tr></thead>
            <tbody>
              <tr><td><strong>Remote chance</strong></td><td class="mono">&gt;0%&ndash;5%</td><td>Almost ruled out</td></tr>
              <tr><td><strong>Highly unlikely</strong></td><td class="mono">10%&ndash;20%</td><td>Very low chance</td></tr>
              <tr><td><strong>Unlikely</strong></td><td class="mono">25%&ndash;35%</td><td>Less probable than not</td></tr>
              <tr><td><strong>Realistic possibility</strong></td><td class="mono">40%&ndash;49%</td><td>Plausible, close to a toss-up</td></tr>
              <tr><td><strong>Likely</strong></td><td class="mono">55%&ndash;75%</td><td>Probable</td></tr>
              <tr><td><strong>Highly likely</strong></td><td class="mono">80%&ndash;90%</td><td>Strong chance</td></tr>
              <tr><td><strong>Almost certain</strong></td><td class="mono">95%&ndash;&lt;100%</td><td>Near certainty</td></tr>
            </tbody>
          </table></div>
        </div>

        <div class="grid2" style="margin-bottom:16px;">
          <div class="card" style="margin-bottom:0;">
            <h2 class="step-kicker">Source Grading (Admiralty Scale &amp; TLP)</h2>
            <div class="tbl-wrap" style="margin-top:8px;" tabindex="0" role="region" aria-label="Admiralty source grading legend"><table aria-label="Admiralty source grading scale">
              <thead><tr><th scope="col">Code</th><th scope="col">Meaning</th></tr></thead>
              <tbody>
                <tr><td class="mono"><strong>A / B</strong></td><td>Completely / Usually reliable source</td></tr>
                <tr><td class="mono"><strong>C / D</strong></td><td>Fairly / Not usually reliable source</td></tr>
                <tr><td class="mono"><strong>E / F</strong></td><td>Unreliable / Reliability cannot be judged</td></tr>
                <tr><td class="mono"><strong>1 / 2</strong></td><td>Confirmed / Probably true information</td></tr>
                <tr><td class="mono"><strong>3 / 4</strong></td><td>Possibly true / Doubtful information</td></tr>
                <tr><td class="mono"><strong>5 / 6</strong></td><td>Improbable / Truth cannot be judged</td></tr>
              </tbody>
            </table></div>
            <div class="muted small" style="margin-top:8px;"><strong>TLP</strong> (Traffic Light Protocol): <span class="mono">CLEAR</span> public · <span class="mono">GREEN</span> community · <span class="mono">AMBER</span> org/need-to-know · <span class="mono">RED</span> named recipients only.</div>
          </div>
          <div class="card" style="margin-bottom:0;">
            <h2 class="step-kicker">Hypothesis Matrix Codes (ACH)</h2>
            <div class="tbl-wrap" style="margin-top:8px;" tabindex="0" role="region" aria-label="ACH scoring codes table"><table aria-label="ACH scoring codes">
              <thead><tr><th scope="col">Code</th><th scope="col">Meaning</th><th scope="col">Penalty</th></tr></thead>
              <tbody>
                <tr><td class="mono"><strong>CC</strong></td><td>Strongly consistent</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>C</strong></td><td>Consistent</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>N</strong></td><td>Neutral / not diagnostic</td><td class="mono">0</td></tr>
                <tr><td class="mono"><strong>I</strong></td><td>Inconsistent</td><td class="mono">1 &times; weight</td></tr>
                <tr><td class="mono"><strong>II</strong></td><td>Strongly inconsistent</td><td class="mono">2 &times; weight</td></tr>
              </tbody>
            </table></div>
            <div class="muted small" style="margin-top:8px;">Lower total penalty = fewer contradictions = better fit. <strong>KAC</strong> = Key Assumptions Check; <strong>SAT</strong> = Structured Analytic Technique; <strong>Brier</strong> = accuracy score (<span class="mono">0.0</span> is perfect, lower is better).</div>
          </div>
        </div>

        <div class="card">
          <h2 class="step-kicker">Graph, Lifecycle &amp; Model Provenance</h2>
          <p style="margin:6px 0 0;">Assessments link to shared assumptions (<span class="mono">ASM-ID#A#</span>) and other records. Open the <strong>Graph</strong> tab to view connected assessments and shared assumptions/sources arranged left &rarr; right in impact-flow order (if the left item changes, the right may need re-checking). Click or press Enter on any node to inspect both upstream dependencies and downstream impact. Ashlar records optional <span class="mono">model</span>, <span class="mono">reasoning_effort</span>, <span class="mono">model_source</span>, and <span class="mono">execution_mode</span> only when known (never guessed), and hides all four during <strong>Strict Blind</strong> review.</p>
        </div>

        <div class="row" style="justify-content:flex-end;">
          <button class="primary" data-action="tab" data-tab="workbench">&larr; Back to Review</button>
        </div>
      </section>
    </main>
  </div>

  <div id="stickyBar" class="sticky-bar hidden"></div>
</div>

<!-- Modal for Saved Source Copy / Markdown / Help -->
<div id="modalBg" class="modal-bg hidden" data-action="modal-backdrop">
  <div id="modalDialog" class="modal" role="dialog" aria-modal="true" aria-labelledby="modalTitle" tabindex="-1">
    <div class="modal-head">
      <div class="row" style="min-width:0;">
        <strong id="modalTitle" style="font-size:13px;"></strong>
        <span id="modalBadges" class="row"></span>
      </div>
      <div class="row">
        <button id="modalActionBtn" class="warn small hidden"></button>
        <button id="modalCopyBtn" class="secondary small hidden">Copy</button>
        <button id="modalCloseBtn" class="secondary small" data-action="close-modal">Close</button>
      </div>
    </div>
    <div class="modal-body">
      <div id="modalWarn" class="warnbox hidden" style="margin-top:0; margin-bottom:10px;" role="alert"></div>
      <pre id="modalPre" class="codebox mono"></pre>
    </div>
  </div>
</div>

<div id="toast" class="toast hidden" role="status" aria-live="polite" aria-atomic="true"></div>

<script__ASHLAR_SCRIPT_NONCE__>
window.__ASHLAR_BOOT__ = __ASHLAR_BOOT_JSON__;
</script>
__ASHLAR_STATIC_BUNDLE_TAG__
<script__ASHLAR_SCRIPT_NONCE__>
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
  const SHELL_PREF_KEY = "ashlar_shell";

  const PHIA_PLAIN = {
    "remote-chance": "Remote chance (<5%)",
    "highly-unlikely": "Highly unlikely (10\u201320%)",
    "unlikely": "Unlikely (25\u201335%)",
    "realistic-possibility": "Realistic possibility (40\u201349%)",
    "likely": "Likely (55\u201375%)",
    "highly-likely": "Highly likely (80\u201390%)",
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
  const ADMIRALTY_REL = {
    A: "A: Completely reliable", B: "B: Usually reliable", C: "C: Fairly reliable",
    D: "D: Not usually reliable", E: "E: Unreliable", F: "F: Reliability cannot be judged"
  };
  const ADMIRALTY_CRED = {
    "1": "1: Confirmed", "2": "2: Probably true", "3": "3: Possibly true",
    "4": "4: Doubtful", "5": "5: Improbable", "6": "6: Truth cannot be judged"
  };
  const DISP_LABEL = {
    endorse: "Agree (Endorse)",
    amend: "Adjust (Amend)",
    defer: "Park (Defer)",
    reject: "Reject",
    retract: "Retract"
  };
  const DISP_TITLE = {
    endorse: "Accept the AI call and mark this assessment approved",
    amend: "Adjust likelihood, confidence, narrative, or matrix cells",
    defer: "Leave parked/open until more evidence or time is available",
    reject: "Reject this assessment as inaccurate or unsupported (inactive)",
    retract: "Retract a previously published/endorsed assessment (permanent terminal state)"
  };
  const RATIONALE_PROMPT = {
    endorse: {
      label: "Rationale for agreeing *",
      placeholder: "e.g. AI reasoning sound against checked sources; A1 caveat noted",
      hint: "Why you agree with the call (a short line like \u201cAI reasoning sound against checked evidence\u201d is fine)."
    },
    amend: {
      label: "Rationale for adjusting *",
      placeholder: "e.g. Lowered to Realistic possibility: single vendor source lacks corroboration",
      hint: "Explain why you changed the likelihood, confidence, statement, or scores."
    },
    defer: {
      label: "Reason for parking *",
      placeholder: "e.g. Waiting for internal EDR telemetry or vendor update before signing off",
      hint: "Note what you are waiting on so you or a teammate knows when to revisit."
    },
    reject: {
      label: "Reason for rejecting *",
      placeholder: "e.g. Circular reporting or misread source invalidates core claim",
      hint: "Explain why this assessment should not be relied on."
    },
    retract: {
      label: "Reason for retracting *",
      placeholder: "e.g. Upstream vendor corrected attribution; no longer safe to rely on",
      hint: "Record why this published assessment is being permanently withdrawn."
    }
  };
  const ACH_LEGEND = "Score guide: CC = Strongly consistent \u00b7 C = Consistent \u00b7 N = Neutral \u00b7 I = Inconsistent (1\u00d7wt) \u00b7 II = Strongly inconsistent (2\u00d7wt). Lower total = better fit.";
  const STATUS_URGENCY = {
    "needs-review": 0, "collection-gap": 1, "in-review": 2, "ai-candidate": 3,
    "deferred": 4, "endorsed": 5, "amended": 5, "human-authored": 5,
    "rejected": 6, "retracted": 7, "superseded": 8
  };

  let workspace = { items: [], graph: { nodes: [], edges: [], width: 920, height: 380 }, calibration: {}, calibration_active: {} };
  let activeKey = null;
  let activePayload = null;
  let activeBlast = null;
  let activeGraphNodeId = null;
  let lastError = null;
  let currentTab = "workbench";
  const mobileMq = window.matchMedia ? window.matchMedia("(max-width: 960px)") : null;
  let queueOpen = mobileMq ? !mobileMq.matches : window.innerWidth > 960;
  let modelsActiveOnly = true;
  let modelsFilter = "auto";
  let modelsSelected = new Set();
  let modelsBatch = { model: "", effort: "", source: "", execMode: "", feedback: null, busy: false };
  const PLACEHOLDER_MODEL_RE = /^(?:subagent(?:[-_][a-z0-9]+)?|agent|llm|ai|model|unknown|default|auto|n\/a|none|tbd)$/i;
  const BUILTIN_MODEL_SUGGESTIONS = [
    "google/gemini-2.5-pro",
    "google/gemini-2.5-flash",
    "google/gemini-3-pro",
    "google/gemini-3-flash",
    "anthropic/claude-opus-4-6",
    "anthropic/claude-sonnet-4-6",
    "openai/gpt-5.2",
    "openai/o3"
  ];
  function isPlaceholderModel(val) {
    return typeof val === "string" && Boolean(val.trim()) && PLACEHOLDER_MODEL_RE.test(val.trim());
  }
  let graphActiveOnly = false;
  let graphShowSources = false;
  let graphShowUnlinked = false;
  let graphShowAllAssumptions = false;
  let graphFocusSelected = false;
  let graphZoomMode = "fit";
  const EDGE_IMPACT_LABEL = {
    depends_on: "depended on by",
    refines: "refined by",
    supported_by: "supports",
    challenges: "challenged by",
    contradicts: "contradicted by",
    supersedes: "superseded by",
    cites_assessment: "cited by",
    has_assumption: "assumption",
    source_group: "cited by"
  };
  let shellKind = (() => {
    try {
      const s = localStorage.getItem(SHELL_PREF_KEY);
      if (s === "posix" || s === "powershell") return s;
    } catch (_) {}
    return /Win/i.test(navigator.platform || "") ? "powershell" : "posix";
  })();

  let loadReqSeq = 0;
  let loadAbort = null;
  let achReqSeq = 0;
  let blastReqSeq = 0;
  let searchTimer = null;
  let modalPrevFocus = null;
  let modalTrapHandler = null;
  let menuKeyHandler = null;
  let confirmRetractKey = null;

  const perKeyState = {};

  function scrollBehavior() {
    return (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) ? "auto" : "smooth";
  }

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
  function trunc(val, maxLen) {
    const s = String(val === null || val === undefined ? "" : val);
    return s.length > maxLen ? s.slice(0, Math.max(1, maxLen - 1)) + "\u2026" : s;
  }
  function safeHref(url) {
    if (typeof url !== "string") return null;
    return /^https?:\/\//i.test(url.trim()) ? url.trim() : null;
  }
  function plainStatus(st) { return STATUS_PLAIN[st] || st || "Unknown"; }
  function plainPhia(id) { return PHIA_PLAIN[id] || id || "Not assigned"; }
  function plainConf(c) { return c ? (c[0].toUpperCase() + c.slice(1) + " confidence") : "No confidence assigned"; }
  function isStrictProfile(meta) { return Boolean(meta && meta.verification_profile === "strict"); }
  function admiraltyTooltip(code) {
    if (!code || typeof code !== "string" || code.length < 2) return "";
    const rel = ADMIRALTY_REL[code[0].toUpperCase()];
    const cred = ADMIRALTY_CRED[code[1]];
    return [rel, cred].filter(Boolean).join(" \u00b7 ");
  }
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
  function allowedViewsList() {
    return Array.isArray(BOOT.allowed_views) && BOOT.allowed_views.length
      ? BOOT.allowed_views
      : ["strict-blind", "light-blind", "full", "consumer"];
  }
  function canUseView(v) { return allowedViewsList().includes(v); }
  function isReadOnlyLive() { return Boolean(BOOT.mode === "live" && BOOT.read_only); }

  function shouldShowEvidenceChecks(meta, st, isBlind, isConsumer, readOnlyLive) {
    if (isConsumer || !meta || meta.is_terminal) return false;
    if (isBlind) return true; // Needed in Blind Step 1 even in read-only demo or offline snapshot
    if (readOnlyLive) return false;
    return Boolean(st && st.weighInOpen && (st.decision === "endorse" || st.decision === "amend"));
  }

  function shouldShowKacChecks(meta, st, isBlind, isStrict, isConsumer, readOnlyLive) {
    if (isConsumer || isStrict || !meta || meta.is_terminal || readOnlyLive) return false;
    if (isBlind) return true; // light-blind when writable or static snapshot
    return Boolean(st && st.weighInOpen && (st.decision === "endorse" || st.decision === "amend"));
  }

  function updateChromeVars() {
    const tb = document.getElementById("topbar");
    const sb = document.getElementById("stickyBar");
    if (tb) document.documentElement.style.setProperty("--topbar-h", `${tb.offsetHeight || 53}px`);
    if (sb && !sb.classList.contains("hidden")) {
      document.documentElement.style.setProperty("--sticky-h", `${sb.offsetHeight || 58}px`);
    } else {
      document.documentElement.style.setProperty("--sticky-h", "10px");
    }
  }
  if (mobileMq && mobileMq.addEventListener) {
    mobileMq.addEventListener("change", e => {
      if (e.matches) queueOpen = false;
      else queueOpen = true;
      updateHeader();
      updateChromeVars();
    });
  }
  window.addEventListener("resize", updateChromeVars);

  function toast(msg, isErr) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.setAttribute("role", isErr ? "alert" : "status");
    el.className = "toast" + (isErr ? " err" : "");
    updateChromeVars();
    clearTimeout(window._ashlarToastTimer);
    window._ashlarToastTimer = setTimeout(() => el.classList.add("hidden"), isErr ? 6500 : 4500);
  }

  function getFocusable(container) {
    return Array.from(container.querySelectorAll(
      'button:not([disabled]):not(.hidden), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter(el => el.offsetParent !== null);
  }

  function openModal(title, text, badges, warnMsg, copyText, extraAction) {
    modalPrevFocus = document.activeElement;
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalBadges").innerHTML = (badges || [])
      .map(b => `<span class="pill ${esc(b.cls || "")}">${esc(b.text)}</span>`).join("");
    const wEl = document.getElementById("modalWarn");
    if (warnMsg) { wEl.textContent = warnMsg; wEl.classList.remove("hidden"); } else { wEl.classList.add("hidden"); }
    document.getElementById("modalPre").textContent = text || "";
    const cpBtn = document.getElementById("modalCopyBtn");
    if (copyText !== undefined && copyText !== null && copyText !== "") {
      cpBtn.classList.remove("hidden");
      cpBtn.onclick = () => copyStr(copyText, "Copied to clipboard.");
    } else {
      cpBtn.classList.add("hidden");
      cpBtn.onclick = null;
    }
    const actBtn = document.getElementById("modalActionBtn");
    if (extraAction && extraAction.label && extraAction.onClick) {
      actBtn.textContent = extraAction.label;
      actBtn.classList.remove("hidden");
      actBtn.onclick = extraAction.onClick;
    } else {
      actBtn.classList.add("hidden");
      actBtn.onclick = null;
    }
    const bg = document.getElementById("modalBg");
    const dlg = document.getElementById("modalDialog");
    bg.classList.remove("hidden");
    const closeBtn = document.getElementById("modalCloseBtn");
    if (closeBtn) closeBtn.focus();
    else dlg.focus();

    if (modalTrapHandler) document.removeEventListener("keydown", modalTrapHandler);
    modalTrapHandler = ev => {
      if (bg.classList.contains("hidden")) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeModal();
        return;
      }
      if (ev.key === "Tab") {
        const focusables = getFocusable(dlg);
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", modalTrapHandler);
  }

  function closeModal() {
    const bg = document.getElementById("modalBg");
    bg.classList.add("hidden");
    if (modalTrapHandler) {
      document.removeEventListener("keydown", modalTrapHandler);
      modalTrapHandler = null;
    }
    if (modalPrevFocus && typeof modalPrevFocus.focus === "function") {
      try { modalPrevFocus.focus(); } catch (_) {}
    }
    modalPrevFocus = null;
  }

  function fallbackCopyText(s) {
    try {
      const ta = document.createElement("textarea");
      ta.value = s;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      ta.style.top = "0";
      ta.style.opacity = "0";
      ta.style.pointerEvents = "none";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand && document.execCommand("copy");
      ta.remove();
      return Boolean(ok);
    } catch (_) {
      return false;
    }
  }
  function copyStr(s, okMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(s)
        .then(() => toast(okMsg))
        .catch(() => {
          if (fallbackCopyText(s)) toast(okMsg);
          else toast("Clipboard unavailable; select and copy manually.", true);
        });
    } else if (fallbackCopyText(s)) {
      toast(okMsg);
    } else {
      toast("Clipboard unavailable; select and copy manually.", true);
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

  async function apiGet(url, signal) {
    const res = await fetch(url, { credentials: "same-origin", signal });
    const data = await res.json().catch(() => ({ error: "Invalid JSON response" }));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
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
    const defView = (BOOT.default_view && canUseView(BOOT.default_view)) ? BOOT.default_view : "full";
    const startsBlind = defView === "strict-blind" || defView === "light-blind";
    perKeyState[key] = {
      stage: startsBlind ? 1 : 2,
      revealedViaGate: false,
      view: defView,
      unanchored: startsBlind,
      blindMode: startsBlind ? (defView === "light-blind" ? "light" : "strict") : "none",
      sawLightBlind: defView === "light-blind",
      lastBlindMode: startsBlind ? (defView === "light-blind" ? "light" : "strict") : "none",
      weighInOpen: false,
      autoSwitchedAmend: false,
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
      feedback: null,
      conflict409: false,
      lastDownstream: null,
      lcOpen: "",
      lcRat: "",
      lcRev: savedReviewer(),
      lcModel: "",
      lcEffort: "",
      lcExecMode: "",
      lcModelSrc: "",
      lcKeepProv: false,
      lcKeepVerified: false,
      lcOut: "confirmed",
      lcNote: "",
      lcForce: false,
      lcFeedback: null,
      flagReason: "",
      provTouched: false,
      provEditOpen: false,
      provModel: "",
      provEffort: "",
      provSource: "",
      provExecMode: "",
      provFeedback: null
    };
    return perKeyState[key];
  }

  function resetReviewDraft(st, status) {
    st.weighInOpen = false;
    st.autoSwitchedAmend = false;
    st.rationale = "";
    st.amendPhia = "";
    st.amendConf = "";
    st.amendClaimStmt = "";
    st.altConsidered = "";
    st.blindChoice = "";
    st.blindChoiceLabel = "";
    st.blindChoiceSkipLikelihood = false;
    st.blindPhia = "";
    st.blindConf = "";
    st.blindCall = "";
    st.verifiedEv = new Set();
    st.reviewedKac = new Set();
    st.cellOverrides = {};
    st.kacOverrides = {};
    st.achPreview = null;
    st.conflict409 = false;
    st.decision = status === "collection-gap" ? "defer" : "endorse";
    st.unanchored = false;
    st.blindMode = "none";
    st.sawLightBlind = false;
    st.revealedViaGate = false;
    confirmRetractKey = null;
  }

  function readOnlyFooterCopy() {
    if (BOOT.mode === "static") return "Offline snapshot (read-only)";
    if (BOOT.protected_dir) return "Read-only demo \u00b7 switch to assessments/ to save reviews";
    return "Read-only mode (--read-only): restart without --read-only to save";
  }

  function updateHeader() {
    const tlpEl = document.getElementById("tlpBanner");
    if (tlpEl) {
      if (BOOT.tlp_warning) {
        tlpEl.textContent = BOOT.tlp_warning;
        tlpEl.classList.remove("hidden");
      } else {
        tlpEl.classList.add("hidden");
      }
    }
    const eb = document.getElementById("envBadge");
    if (BOOT.mode === "static") {
      eb.textContent = "Offline Snapshot";
      eb.className = "pill pri";
      eb.title = "Portable single-file HTML snapshot. Run the copied CLI commands to save changes.";
    } else if (BOOT.read_only) {
      eb.textContent = BOOT.protected_dir ? "Read-only Demo" : "Read-only Mode";
      eb.className = "pill warn";
      eb.title = BOOT.protected_dir
        ? "Reference suite (examples/ or tests/fixtures/) is auto-protected. Serve assessments/ to save live reviews."
        : "Server was started with --read-only. Restart without --read-only to enable live saves.";
    } else {
      eb.textContent = "Live Workspace";
      eb.className = "pill ok";
      eb.title = "Live localhost server with write-through saves to disk.";
    }
    const allItems = workspace.items || [];
    const btnQ = document.getElementById("btnQueue");
    btnQ.textContent = `Queue (${allItems.length})`;
    btnQ.setAttribute("aria-expanded", queueOpen ? "true" : "false");
    btnQ.className = queueOpen ? "secondary" : "ghost";
    document.getElementById("queueRail").classList.toggle("collapsed", !queueOpen);
    updateChromeVars();
  }

  function toggleQueue() {
    queueOpen = !queueOpen;
    updateHeader();
  }

  function closeMoreMenu(refocusBtn) {
    const menu = document.getElementById("moreMenu");
    const btn = document.getElementById("btnMore");
    if (!menu || menu.classList.contains("hidden")) return;
    menu.classList.add("hidden");
    if (btn) btn.setAttribute("aria-expanded", "false");
    if (menuKeyHandler) {
      document.removeEventListener("keydown", menuKeyHandler);
      menuKeyHandler = null;
    }
    if (refocusBtn && btn) btn.focus();
  }

  function toggleMoreMenu(ev) {
    if (ev) ev.stopPropagation();
    const menu = document.getElementById("moreMenu");
    const btn = document.getElementById("btnMore");
    if (!menu.classList.contains("hidden")) { closeMoreMenu(false); return; }
    const items = [];
    if (activePayload) {
      const meta = activePayload.meta;
      const st = getState(meta);
      items.push(`<div class="menu-label" role="presentation">Current Assessment</div>`);
      if (st.stage === 1 && !meta.is_terminal) {
        const altView = st.view === "strict-blind" ? "light-blind" : "strict-blind";
        if (canUseView(altView)) {
          const altLabel = altView === "light-blind" ? "Switch to Light Blind (shows AI scores)" : "Switch to Strict Blind (hides AI scores)";
          items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="view" data-menu-arg="${altView}">${esc(altLabel)}</button>`);
        }
        if (canUseView("full")) {
          items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="skip">Exit blind review (show AI draft)</button>`);
        }
      } else {
        if (!meta.is_terminal && GATE_STATUSES.has(meta.status) && (canUseView("strict-blind") || canUseView("light-blind"))) {
          items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="startBlind">Try Blind Review (hide AI call)</button>`);
        }
        if (canUseView("full")) {
          const isFull = st.view === "full";
          items.push(`<button role="menuitemradio" aria-checked="${isFull ? "true" : "false"}" tabindex="-1" data-action="menu" data-menu-act="view" data-menu-arg="full">${isFull ? "\u2713 " : ""}Full Audit View</button>`);
        }
        if (canUseView("consumer")) {
          const isCon = st.view === "consumer";
          items.push(`<button role="menuitemradio" aria-checked="${isCon ? "true" : "false"}" tabindex="-1" data-action="menu" data-menu-act="view" data-menu-arg="consumer">${isCon ? "\u2713 " : ""}Stakeholder Brief View</button>`);
        }
      }
      items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="markdown">View Markdown source</button>`);
      if (st.view !== "consumer") {
        items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="cli">Copy equivalent CLI command</button>`);
      }
      if (BOOT.mode === "live") {
        items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="stix">Export STIX 2.1 bundle</button>`);
      }
      items.push(`<div class="menu-sep" role="separator"></div>`);
    }
    items.push(`<div class="menu-label" role="presentation">Workspace</div>`);
    if (BOOT.mode === "live") items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="refresh">Refresh workspace</button>`);
    items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="shell">CLI shell: ${shellKind === "powershell" ? "PowerShell" : "POSIX"} (switch)</button>`);
    items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="guide">How review works (Guide)</button>`);
    items.push(`<button role="menuitem" tabindex="-1" data-action="menu" data-menu-act="theme">Toggle Light / Dark theme</button>`);
    menu.innerHTML = items.join("");
    menu.classList.remove("hidden");
    btn.setAttribute("aria-expanded", "true");
    const menuSelector = '[role="menuitem"], [role="menuitemradio"]';
    const menuButtons = Array.from(menu.querySelectorAll(menuSelector));
    if (menuButtons.length) menuButtons[0].focus();

    if (menuKeyHandler) document.removeEventListener("keydown", menuKeyHandler);
    menuKeyHandler = ke => {
      if (menu.classList.contains("hidden")) return;
      const btns = Array.from(menu.querySelectorAll(menuSelector));
      const idx = btns.indexOf(document.activeElement);
      if (ke.key === "Escape") { ke.preventDefault(); closeMoreMenu(true); return; }
      if (!btns.length) return;
      if (ke.key === "ArrowDown") { ke.preventDefault(); btns[(idx + 1) % btns.length].focus(); }
      else if (ke.key === "ArrowUp") { ke.preventDefault(); btns[(idx - 1 + btns.length) % btns.length].focus(); }
      else if (ke.key === "Home") { ke.preventDefault(); btns[0].focus(); }
      else if (ke.key === "End") { ke.preventDefault(); btns[btns.length - 1].focus(); }
    };
    document.addEventListener("keydown", menuKeyHandler);
  }
  document.addEventListener("click", ev => {
    const wrap = ev.target && typeof ev.target.closest === "function" ? ev.target.closest(".menu-wrap") : null;
    if (!wrap) closeMoreMenu(false);
  });

  async function menuAction(act, arg) {
    closeMoreMenu(false);
    if (act === "theme") toggleTheme();
    else if (act === "shell") {
      shellKind = shellKind === "powershell" ? "posix" : "powershell";
      try { localStorage.setItem(SHELL_PREF_KEY, shellKind); } catch (_) {}
      toast(`CLI command quoting set to ${shellKind === "powershell" ? "PowerShell" : "POSIX (bash/zsh)"}.`);
      renderWorkbench();
    }
    else if (act === "guide") switchTab("guide");
    else if (act === "startBlind") await startBlindReview();
    else if (act === "refresh") await refreshWorkspace(true);
    else if (act === "view" && activePayload && canUseView(arg)) {
      if (currentTab !== "workbench") switchTab("workbench");
      const st = getState(activePayload.meta);
      st.view = arg;
      if (st.stage === 1) {
        if (arg === "light-blind") {
          st.sawLightBlind = true;
          st.blindMode = "light";
          st.lastBlindMode = "light";
        } else if (arg === "strict-blind") {
          // Sticky downgrade: once light-blind was exposed in this session, never upgrade back to strict.
          st.blindMode = st.sawLightBlind ? "light" : "strict";
          st.lastBlindMode = st.blindMode;
        } else {
          st.stage = 2;
          st.unanchored = false;
          st.blindMode = "none";
          st.revealedViaGate = false;
        }
      }
      await loadAssessment(activePayload.meta.assessment_id, activePayload.meta.version, false);
      window.scrollTo({ top: 0, behavior: scrollBehavior() });
      const viewNames = {
        full: "Full Audit View",
        consumer: "Stakeholder Brief View",
        "light-blind": "Light Blind View",
        "strict-blind": "Strict Blind View"
      };
      toast(`Switched to ${viewNames[arg] || arg}.`);
    } else if (act === "skip") await skipBlindGate();
    else if (act === "markdown") showMarkdownModal();
    else if (act === "cli") copyCli();
    else if (act === "stix") downloadStix();
  }

  function formatModelProfile(prov) {
    if (!prov || typeof prov !== "object") return null;
    const m = typeof prov.model === "string" && prov.model.trim() ? prov.model.trim() : null;
    const e = typeof prov.reasoning_effort === "string" && prov.reasoning_effort.trim() ? prov.reasoning_effort.trim() : null;
    if (m && e) return `${m}@${e}`;
    if (m) return m;
    if (e) return `unknown@${e}`;
    return null;
  }
  function modelProfileKey(item) { return formatModelProfile(item) || "unknown"; }

  function populateClaimTypeFilter() {
    const sel = document.getElementById("fType");
    const cur = sel.value;
    const types = Array.from(new Set((workspace.items || []).map(i => i.claim_type).filter(Boolean))).sort();
    sel.innerHTML = `<option value="all">All types</option>` +
      types.map(t => `<option value="${esc(t)}">${esc(t.replace(/-/g, " "))}</option>`).join("");
    if (types.includes(cur)) sel.value = cur;
  }
  function populateModelFilter() {
    const sel = document.getElementById("fModel");
    if (!sel) return;
    const cur = sel.value;
    const models = Array.from(new Set((workspace.items || []).map(i => i.model).filter(m => typeof m === "string" && m.trim()))).sort();
    const hasUnknown = (workspace.items || []).some(i => !i.model);
    let opts = `<option value="all">All models</option>` +
      models.map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join("");
    if (hasUnknown) opts += `<option value="__unknown__">Unrecorded (unknown)</option>`;
    sel.innerHTML = opts;
    if (cur === "__unknown__" && hasUnknown) sel.value = cur;
    else if (models.includes(cur)) sel.value = cur;
  }
  function populateModelSuggestions() {
    const dl = document.getElementById("modelSuggestions");
    if (!dl) return;
    const seen = new Set();
    const list = [];
    const wsModels = Array.from(new Set(
      (workspace.items || [])
        .map(i => (typeof i.model === "string" ? i.model.trim() : ""))
        .filter(m => m && !isPlaceholderModel(m))
    )).sort();
    wsModels.forEach(m => { if (!seen.has(m)) { seen.add(m); list.push(m); } });
    BUILTIN_MODEL_SUGGESTIONS.forEach(m => { if (!seen.has(m)) { seen.add(m); list.push(m); } });
    dl.innerHTML = list.map(m => `<option value="${esc(m)}"></option>`).join("");
  }

  function switchTab(tab) {
    currentTab = tab;
    const tabs = [
      ["workbench", "tabWorkbench", "viewWorkbench", false],
      ["graph", "tabGraph", "viewGraph", true],
      ["models", "tabModels", "viewModels", true],
      ["guide", null, "viewGuide", false]
    ];
    const mc = document.getElementById("mainContent");
    tabs.forEach(([id, btnId, secId, wide]) => {
      const active = id === tab;
      document.getElementById(secId).classList.toggle("hidden", !active);
      if (btnId) {
        const b = document.getElementById(btnId);
        if (b) {
          b.className = active ? "primary" : "secondary";
          b.setAttribute("aria-selected", active ? "true" : "false");
          b.setAttribute("tabindex", active ? "0" : "-1");
        }
      }
      if (active) mc.classList.toggle("wide", wide);
    });
    if (mobileMq && mobileMq.matches && queueOpen && tab !== "workbench") {
      queueOpen = false;
      updateHeader();
    }
    if (tab === "graph") {
      document.getElementById("stickyBar").classList.add("hidden");
      renderGraph(); renderBlastPanel();
    } else if (tab === "models") {
      document.getElementById("stickyBar").classList.add("hidden");
      renderModelsView();
    } else if (tab === "guide") {
      document.getElementById("stickyBar").classList.add("hidden");
      window.scrollTo({ top: 0, behavior: "auto" });
    } else {
      updateStickyBar();
    }
    updateChromeVars();
  }

  async function refreshWorkspace(resetProvTouched) {
    if (BOOT.mode === "static") return;
    try {
      const q = graphActiveOnly ? "?active_only=true" : "";
      workspace = await apiGet(`/api/workspace${q}`);
      if (resetProvTouched) {
        Object.values(perKeyState).forEach(st => { st.provTouched = false; });
      }
      updateHeader();
      populateClaimTypeFilter();
      populateModelFilter();
      populateModelSuggestions();
      renderArchive();
      if (activeKey) {
        const [aid, vStr] = activeKey.split("@v");
        await loadAssessment(aid, Number(vStr), false);
      }
      if (currentTab === "graph") {
        renderGraph();
        if (activeBlast && activeBlast.target) await runBlast(activeBlast.target);
        else renderBlastPanel();
      }
      if (currentTab === "models") renderModelsView();
      toast("Workspace refreshed.");
    } catch (err) {
      toast(`Refresh failed: ${err.message}`, true);
    }
  }

  function isOverdueItem(i, nowMs) {
    if (!i.review_by || INACTIVE_STATUSES.has(i.status)) return false;
    const rb = Date.parse(i.review_by);
    return !isNaN(rb) && rb < nowMs;
  }

  function countActiveFilters() {
    let n = 0;
    if ((document.getElementById("fSearch").value || "").trim()) n++;
    if (document.getElementById("fStatus").value !== "all") n++;
    if (document.getElementById("fTier").value !== "all") n++;
    if (document.getElementById("fType").value !== "all") n++;
    if (document.getElementById("fModel").value !== "all") n++;
    if (document.getElementById("fEffort").value !== "all") n++;
    if (document.getElementById("fFragile").checked) n++;
    if (document.getElementById("fActive").checked) n++;
    if (document.getElementById("fOverdue").checked) n++;
    return n;
  }

  function resetAllFilters() {
    document.getElementById("fSearch").value = "";
    document.getElementById("fStatus").value = "all";
    document.getElementById("fTier").value = "all";
    document.getElementById("fType").value = "all";
    document.getElementById("fModel").value = "all";
    document.getElementById("fEffort").value = "all";
    document.getElementById("fFragile").checked = false;
    document.getElementById("fActive").checked = false;
    document.getElementById("fOverdue").checked = false;
    renderArchive();
  }

  function renderArchive() {
    const q = (document.getElementById("fSearch").value || "").toLowerCase().trim();
    const sf = document.getElementById("fStatus").value;
    const tf = document.getElementById("fTier").value;
    const ctf = document.getElementById("fType").value;
    const mf = (document.getElementById("fModel") || {}).value || "all";
    const ef = (document.getElementById("fEffort") || {}).value || "all";
    const sortBy = (document.getElementById("fSort") || {}).value || "urgency";
    const fragOnly = document.getElementById("fFragile").checked;
    const activeOnly = document.getElementById("fActive").checked;
    const overdueOnly = document.getElementById("fOverdue").checked;
    const nowMs = Date.now();
    const allItems = workspace.items || [];
    const overdueCount = allItems.filter(i => isOverdueItem(i, nowMs)).length;
    const activeFilterCount = countActiveFilters();

    const btnF = document.getElementById("btnFilters");
    if (btnF) btnF.textContent = activeFilterCount ? `Filters (${activeFilterCount})` : "Filters";
    const qsb = document.getElementById("queueSummaryBar");
    if (qsb) {
      const bits = [];
      if (overdueCount) bits.push(`<span class="pill err" style="font-size:11.5px;">${overdueCount} overdue</span>`);
      if (workspace.total_indexed && workspace.total_indexed > allItems.length) {
        bits.push(`<span class="pill warn" style="font-size:11.5px;">Showing ${allItems.length}/${workspace.total_indexed}</span>`);
      }
      qsb.innerHTML = `<span class="tabular">${allItems.length} total</span>` +
        `<span class="row" style="gap:4px;">${bits.join("")}${activeFilterCount ? `<button class="ghost small" style="padding:1px 5px;" data-action="reset-filters">Reset</button>` : ""}</span>`;
    }

    const list = allItems.filter(i => {
      const k = keyOf(i);
      const st = perKeyState[k];
      const inBlindNow = Boolean(k === activeKey && st && st.stage === 1);
      if (activeOnly && INACTIVE_STATUSES.has(i.status)) return false;
      if (sf === "unreviewed" && !["ai-candidate", "in-review"].includes(i.status)) return false;
      if (sf === "collection-gap" && i.status !== "collection-gap") return false;
      if (sf === "approved" && !["endorsed", "amended", "human-authored"].includes(i.status)) return false;
      if (sf === "needs-review" && i.status !== "needs-review") return false;
      if (sf === "deferred" && i.status !== "deferred") return false;
      if (sf === "superseded" && !["superseded", "retracted", "rejected"].includes(i.status)) return false;
      if (tf !== "all" && String(i.tier || "") !== tf) return false;
      if (ctf !== "all" && i.claim_type !== ctf) return false;
      if (mf === "__unknown__" && i.model) return false;
      if (mf !== "all" && mf !== "__unknown__" && i.model !== mf) return false;
      if (ef === "__unset__" && i.reasoning_effort) return false;
      if (ef !== "all" && ef !== "__unset__" && i.reasoning_effort !== ef) return false;
      if (fragOnly && !(i.fragile_assumptions && i.fragile_assumptions.length)) return false;
      if (overdueOnly && !isOverdueItem(i, nowMs)) return false;
      if (q) {
        const safeFields = inBlindNow
          ? [i.assessment_id, i.title, i.question, i.claim_type, i.owner, (i.requirement_ids || []).join(" ")]
          : [
              i.assessment_id, i.title, i.question, i.claim_statement, i.claim_type,
              i.status, i.model, i.reasoning_effort, i.execution_mode,
              i.owner, i.outcome, (i.consumers || []).join(" "), (i.requirement_ids || []).join(" "), (i.sats || []).join(" "),
              (i.fragile_assumptions || []).map(a => a.statement || a.id || "").join(" ")
            ];
        if (!safeFields.join(" ").toLowerCase().includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      if (sortBy === "updated") {
        return String(b.updated_at || b.created_at || "").localeCompare(String(a.updated_at || a.created_at || ""));
      }
      if (sortBy === "tier") {
        return (Number(b.tier || 0) - Number(a.tier || 0)) || String(a.assessment_id).localeCompare(String(b.assessment_id));
      }
      if (sortBy === "id") {
        return String(a.assessment_id).localeCompare(String(b.assessment_id)) || (Number(b.version || 0) - Number(a.version || 0));
      }
      const ua = STATUS_URGENCY[a.status] ?? 5;
      const ub = STATUS_URGENCY[b.status] ?? 5;
      if (ua !== ub) return ua - ub;
      return (Number(b.tier || 0) - Number(a.tier || 0)) || String(a.assessment_id).localeCompare(String(b.assessment_id));
    });

    const el = document.getElementById("archiveList");
    if (!list.length) {
      el.innerHTML = `<div class="muted small" style="padding:14px;">No matching assessments.<div style="margin-top:8px;"><button class="secondary small" data-action="reset-filters">Clear filters</button></div></div>`;
      return;
    }
    el.innerHTML = list.map(i => {
      const k = keyOf(i);
      const st = perKeyState[k];
      const isAct = k === activeKey;
      const hideBlind = Boolean(isAct && st && st.stage === 1);
      const isUnrev = GATE_STATUSES.has(i.status);
      // Never leak AI verdict (claim_statement) on unreviewed or blind-mode items!
      const rawLabel = (hideBlind || isUnrev)
        ? (i.title || i.question || i.assessment_id)
        : (i.title || i.question || i.claim_statement || i.assessment_id);
      const statusBadge = hideBlind
        ? `<span class="pill pri" style="font-size:11px;">Blind</span>`
        : `<span class="pill ${statusTone(i.status)}" style="font-size:11px;">${esc(plainStatus(i.status))}</span>`;
      const singleSrc = (!hideBlind && i.tier >= 2 && i.unique_source_count <= 1 && !INACTIVE_STATUSES.has(i.status))
        ? `<span class="pill warn" style="font-size:11px;">1 src</span>` : "";
      const overdue = !hideBlind && isOverdueItem(i, nowMs)
        ? `<span class="pill err" style="font-size:11px;">Overdue</span>` : "";
      const phiaBit = hideBlind
        ? `Hidden`
        : (i.phia ? esc(plainPhia(i.phia).split(" (")[0]) : (i.status === "collection-gap" ? `Halted` : `-`));
      const metaRight = [overdue, singleSrc].filter(Boolean).join(" ");
      return `<button class="queue-item ${isAct ? "active" : ""} ${INACTIVE_STATUSES.has(i.status) ? "inactive" : ""}" ${isAct ? 'aria-current="true"' : ""} data-action="select-asm" data-aid="${esc(i.assessment_id)}" data-ver="${Number(i.version)}">
        <div class="between" style="gap:4px;">
          <span class="mono small" style="font-weight:600;">${esc(i.assessment_id)}${Number(i.version) > 1 ? ` v${Number(i.version)}` : ""}</span>
          ${statusBadge}
        </div>
        <div class="clamp2" style="margin-top:4px; font-weight:500; font-size:12.5px; line-height:1.35;">${esc(rawLabel)}</div>
        <div class="between muted small" style="margin-top:5px; gap:6px;">
          <span>${esc(TIER_PLAIN[i.tier] || "Standard")} &middot; ${phiaBit}</span>
          ${metaRight ? `<span class="row" style="gap:4px;">${metaRight}</span>` : ""}
        </div>
      </button>`;
    }).join("");
  }

  async function selectAssessment(aid, ver) {
    if (mobileMq && mobileMq.matches && queueOpen) {
      queueOpen = false;
      updateHeader();
    }
    switchTab("workbench");
    await loadAssessment(aid, ver, true);
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  async function loadAssessment(aid, ver, resetViewIfNew) {
    const k = `${aid}@v${ver}`;
    activeKey = k;
    const mySeq = ++loadReqSeq;
    if (loadAbort) {
      try { loadAbort.abort(); } catch (_) {}
      loadAbort = null;
    }
    const item = (workspace.items || []).find(i => keyOf(i) === k) || { assessment_id: aid, version: ver, status: "ai-candidate", tier: 2 };
    const st = getState(item);
    if (!canUseView(st.view)) st.view = allowedViewsList()[0];
    lastError = null;
    try {
      let nextPayload = null;
      if (BOOT.mode === "static") {
        const entry = STATIC_BUNDLE && STATIC_BUNDLE.records && STATIC_BUNDLE.records[k];
        if (!entry || !entry.views || !entry.views[st.view]) throw new Error(`Record ${k} (${st.view}) not found in snapshot.`);
        nextPayload = entry.views[st.view];
      } else {
        loadAbort = (typeof AbortController !== "undefined") ? new AbortController() : null;
        nextPayload = await apiGet(
          `/api/assessments/${encodeURIComponent(aid)}?version=${ver}&view=${encodeURIComponent(st.view)}`,
          loadAbort ? loadAbort.signal : undefined
        );
      }
      if (mySeq !== loadReqSeq || activeKey !== k) return;
      activePayload = nextPayload;
      if (resetViewIfNew && activePayload && activePayload.meta) {
        if (st.stage === 1 && st.view !== "strict-blind" && st.view !== "light-blind") {
          st.view = activePayload.meta.default_blind_view;
        }
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (mySeq !== loadReqSeq || activeKey !== k) return;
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
    const derivedNote = bd.derived_count > 0 ? ` \u00b7 ${bd.derived_count} repost/derived excluded from count` : "";
    return `<strong>${u} independent source${u === 1 ? "" : "s"}</strong><span class="muted">${esc(detail + derivedNote)}</span>`;
  }

  function computeAchLocal(hyps, rows, overridesMap, useBlankBase, serverSens) {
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
    if (!ranked.length) return { totals, scoredCounts, margin: 0, tied: [], closeCall: false, leading: null, sensitivity: serverSens || null };
    const minS = ranked[0].score;
    const tied = ranked.filter(x => x.score === minS).map(x => x.id);
    const margin = ranked.length > 1 ? ranked[1].score - minS : 0;
    const sensObj = (!Object.keys(overridesMap || {}).length && serverSens) ? serverSens : null;
    const closeCall = sensObj && typeof sensObj.close_call === "boolean"
      ? sensObj.close_call
      : (margin <= 2 || Boolean(sensObj && (sensObj.any_removal_flips_or_ties || sensObj.any_group_removal_flips_or_ties)));
    return {
      totals,
      scoredCounts,
      margin: (sensObj && typeof sensObj.score_margin === "number") ? sensObj.score_margin : margin,
      tied: (sensObj && Array.isArray(sensObj.tied_leading_hypothesis_ids) && sensObj.tied_leading_hypothesis_ids.length)
        ? sensObj.tied_leading_hypothesis_ids
        : tied,
      closeCall,
      leading: tied[0],
      runnerUp: ranked[1] ? ranked[1].id : null,
      sensitivity: sensObj
    };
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
    const otherTxt = others.length ? ` \u00b7 Alternatives: ${others.join(", ")}` : "";
    const sens = calc.sensitivity || {};
    const flipNote = (sens.single_group_dominant || sens.any_group_removal_flips_or_ties)
      ? " [single-group fragile]"
      : (sens.any_removal_flips_or_ties ? " [flips if 1 row removed]" : "");
    if (tied.length > 1) {
      return `Tied best fit: ${tied.map(labelOf).join(" and ")} at ${calc.totals[tied[0]]} penalty pts (close call)${flipNote}${otherTxt}.`;
    }
    const lead = tied[0];
    const cc = calc.closeCall ? " - close call" : "";
    return `Best fit: ${labelOf(lead)} (${calc.totals[lead]} pts, margin ${calc.margin}${cc})${flipNote}${otherTxt}.`;
  }

  function formatNarrativeWithCitations(text, validIds) {
    if (!text) return "";
    const parts = String(text).split(/(\[[A-Za-z0-9_,\s-]+\])/g);
    return parts.map(part => {
      if (part.startsWith("[") && part.endsWith("]")) {
        const inner = part.slice(1, -1);
        const toks = inner.split(",").map(t => t.trim()).filter(Boolean);
        if (toks.length && toks.every(t => validIds.has(t))) {
          return "[" + toks.map(t => `<button type="button" class="cite-btn mono" data-action="jump-ev" data-ev="${esc(t)}" title="Jump to evidence ${esc(t)}">${esc(t)}</button>`).join(", ") + "]";
        }
      }
      return esc(part);
    }).join("");
  }

  function renderCiteChips(refs, validIds) {
    if (!Array.isArray(refs) || !refs.length) return "";
    return refs.map(r => validIds && validIds.has(r)
      ? `<button type="button" class="cite-btn mono" data-action="jump-ev" data-ev="${esc(r)}">${esc(r)}</button>`
      : `<span class="pill mono" style="font-size:11.5px;">${esc(r)}</span>`).join(" ");
  }

  function jumpToEvidence(evId) {
    const st = activePayload ? getState(activePayload.meta) : null;
    if (st) { st.openDrawers.add("drawer-evidence"); st.openDrawers.delete("closed:drawer-evidence"); }
    if (!document.getElementById(`ev-item-${evId}`) && st && !st.showAllEvidence) {
      st.showAllEvidence = true;
      renderWorkbench();
    }
    const drw = document.getElementById("drawer-evidence");
    if (drw) drw.open = true;
    setTimeout(() => {
      const row = document.getElementById(`ev-item-${evId}`);
      if (row) {
        row.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
        row.classList.add("flash");
        setTimeout(() => row.classList.remove("flash"), 1600);
      }
    }, 40);
  }

  function drawerHtml(id, title, rightBadge, bodyHtml, defaultOpen, isSub) {
    const st = activePayload ? getState(activePayload.meta) : null;
    let isOpen = Boolean(defaultOpen);
    if (st) {
      if (st.openDrawers.has(id)) isOpen = true;
      else if (st.openDrawers.has(`closed:${id}`)) isOpen = false;
    }
    const cls = isSub ? "sub-drawer" : "drawer";
    return `<details class="${cls}" id="${esc(id)}" ${isOpen ? "open" : ""}>
      <summary><span class="sum-left">${esc(title)}</span>${rightBadge ? `<span class="sum-right">${rightBadge}</span>` : ""}</summary>
      <div class="drawer-body">${bodyHtml}</div>
    </details>`;
  }

  function formatEvidenceDrawerMeta(evList, meta, st, isConsumer, showEvChecks) {
    const evDerived = (meta.source_breakdown || {}).derived_count || 0;
    const evBg = (meta.source_breakdown || {}).baseline_context_count || 0;
    let firstSeg = `${evList.length} item${evList.length === 1 ? "" : "s"}`;
    if (showEvChecks) {
      firstSeg = `${st.verifiedEv.size}/${evList.length} checked`;
    } else if (!isConsumer) {
      const priorVer = evList.filter(e => e.verified_by_human).length;
      if (priorVer > 0) firstSeg = `${priorVer}/${evList.length} verified`;
    }
    return [
      firstSeg,
      evDerived ? `${evDerived} repost` : "",
      evBg ? `${evBg} bg` : ""
    ].filter(Boolean).join(" \u00b7 ");
  }

  function formatKacDrawerMeta(assumps, upstreamAssumps, st, showKacChecks) {
    const totalCount = assumps.length + upstreamAssumps.length;
    const highCount = assumps.filter(a => a.fragility === "high").length;
    if (showKacChecks) {
      const highLeft = assumps.filter(a => a.fragility === "high" && !st.reviewedKac.has(a.id)).length;
      const checkedCount = assumps.filter(a => st.reviewedKac.has(a.id)).length +
        upstreamAssumps.filter(u => st.reviewedKac.has(u.target_id)).length;
      return `${highLeft > 0 ? `<span class="pill warn">${highLeft} high risk</span> ` : ""}<span class="muted small">${checkedCount}/${totalCount} checked</span>`;
    }
    return `${highCount > 0 ? `<span class="pill warn">${highCount} high risk</span> ` : ""}<span class="muted small">${totalCount} total</span>`;
  }

  function renderEvidenceItems(evList, st, isBlind, isConsumer, limitCount, showChecks) {
    const canCheck = Boolean(showChecks);
    const showSlice = limitCount && !st.showAllEvidence && evList.length > limitCount;
    const visible = showSlice ? evList.slice(0, limitCount) : evList;
    let html = visible.map(ev => {
      const sg = ev.source_grading || {};
      const alertTags = [];
      if (ev.observation_kind && ev.observation_kind !== "incident-observation" && ev.observation_kind !== "osint-report") {
        const lbl = ev.observation_kind === "baseline-context" ? "background" : ev.observation_kind;
        alertTags.push(`<span class="muted small">${esc(lbl)}</span>`);
      }
      if (sg.derived_from && sg.derived_from.length) alertTags.push(`<span class="pill warn">repost of ${esc(sg.derived_from.join(", "))}</span>`);
      if (!isConsumer && sg.deception_risk && sg.deception_risk !== "low") alertTags.push(`<span class="pill warn">deception: ${esc(sg.deception_risk)}</span>`);
      if (!isBlind && !isConsumer && ev.verified_by_human) {
        if (canCheck) {
          alertTags.push(`<span class="pill ok" title="Verified in a prior review; tick the box if you also spot-checked it for this review">verified (prior)</span>`);
        } else {
          alertTags.push(`<span class="pill ok" title="Verified in a prior review">verified</span>`);
        }
      }
      const admCode = sg.admiralty_grade && sg.admiralty_grade.code;
      const gradeLabel = [sg.simple_grade, admCode].filter(Boolean).join(" ");
      const gradeTitle = admiraltyTooltip(admCode);
      const quietMeta = [];
      if (ev.source_group) quietMeta.push(esc(ev.source_group));
      if (gradeLabel) quietMeta.push(`<span ${gradeTitle ? `title="${esc(gradeTitle)}"` : ""}>${esc(gradeLabel)}</span>`);
      if (ev.tlp && ev.tlp !== "TLP:CLEAR") quietMeta.push(esc(ev.tlp));
      const href = safeHref(ev.source_ref);
      const checked = st.verifiedEv.has(ev.id);
      const hasL2 = Boolean(ev.snapshot_ref || ev.workpaper_ref);
      let snapBtn = "";
      if (hasL2 && !isConsumer) {
        if (BOOT.mode === "static" && !BOOT.include_snapshots) {
          snapBtn = `<span class="muted small" title="Re-run export-html with --include-snapshots to bundle saved copies">No copy</span>`;
        } else {
          snapBtn = `<button type="button" class="ghost small" style="padding:2px 6px;" data-action="open-snap" data-ev="${esc(ev.id)}">Saved copy</button>`;
        }
      }
      const detailBits = [];
      if (ev.excerpt) detailBits.push(`<div class="small muted" style="font-style:italic;">\u201c${esc(trunc(ev.excerpt, 280))}\u201d</div>`);
      if (ev.captured_at || sg.notes) {
        detailBits.push(`<div class="muted small" style="margin-top:${ev.excerpt ? "4px" : "0"};">${ev.captured_at ? `Captured ${esc(String(ev.captured_at).slice(0, 10))}` : ""}${ev.captured_at && sg.notes ? " \u00b7 " : ""}${sg.notes ? esc(sg.notes) : ""}</div>`);
      }
      if (!href && ev.source_ref) detailBits.push(`<div class="muted mono small" style="margin-top:3px; overflow-wrap:anywhere;">${esc(ev.source_ref)}</div>`);
      const detailsHtml = (ev.excerpt || sg.notes || (!href && ev.source_ref))
        ? `<details class="inline-more"><summary>Notes &amp; excerpt</summary><div class="inline-more-body">${detailBits.join("")}</div></details>`
        : (ev.captured_at ? `<div class="muted small" style="margin-top:3px;">Captured ${esc(String(ev.captured_at).slice(0, 10))}</div>` : "");
      return `<div class="ev-item ${canCheck && checked ? "checked" : ""}" id="ev-item-${esc(ev.id)}">
        ${canCheck ? `<input type="checkbox" id="ev-chk-${esc(ev.id)}" ${checked ? "checked" : ""} aria-label="Mark ${esc(ev.id)} checked for this review" data-change-action="toggle-ev" data-ev="${esc(ev.id)}" />` : ""}
        <div class="ev-body">
          <div class="between" style="gap:6px;">
            <div class="row" style="gap:6px;">
              <strong class="mono">${esc(ev.id)}</strong>
              ${quietMeta.length ? `<span class="small muted">${quietMeta.join(" &middot; ")}</span>` : ""}
              ${alertTags.join("")}
            </div>
            <div class="row" style="gap:6px;">
              ${snapBtn}
              ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="small" style="color:var(--primary-text); text-decoration:none;">Source &#8599;<span class="sr-only"> (opens in new tab)</span></a>` : ""}
            </div>
          </div>
          <div style="margin-top:4px;">${esc(ev.summary || "")}</div>
          ${detailsHtml}
        </div>
      </div>`;
    }).join("");
    if (showSlice) {
      html += `<button type="button" class="secondary" style="width:100%;" data-action="expand-ev">Show all ${evList.length} evidence items (${evList.length - visible.length} more)</button>`;
    }
    return html;
  }

  function renderSatDrawer(art, meta, st, isBlind, isStrict, isConsumer, validEvIds, forceDefaultOpen, asSub) {
    const tech = art.technique;
    if (tech === "quality-of-info") {
      const gapCount = (art.corroboration_gaps || []).length;
      const circCount = (art.circularity_flags || []).length;
      const decepCount = (art.deception_flags || []).length;
      if (!gapCount && !circCount && !decepCount) return "";
      const badgeBits = [];
      if (gapCount) badgeBits.push(`${gapCount} gap${gapCount === 1 ? "" : "s"}`);
      if (circCount) badgeBits.push(`${circCount} circular`);
      if (decepCount) badgeBits.push(`${decepCount} deception`);
      if (!isStrict && art.overall_quality) badgeBits.push(`${art.overall_quality} quality`);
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
      return drawerHtml("drawer-qoi", "Source quality & corroboration gaps", `<span class="muted small">${esc(badgeBits.join(" \u00b7 "))}</span>`, body, forceDefaultOpen, asSub);
    }

    if (tech === "ach") {
      const hyps = art.hypotheses || [];
      const rows = art._matrix_rows || [];
      const calc = isStrict
        ? computeAchLocal(hyps, rows, st.scratchScores, true, null)
        : (st.achPreview || computeAchLocal(hyps, rows, st.cellOverrides, false, art.sensitivity || null));
      const ovCount = Object.keys(st.cellOverrides).length;
      const title = isStrict
        ? `Optional: Score hypotheses yourself (${hyps.length} \u00d7 ${rows.length})`
        : `Hypothesis matrix (${hyps.length} \u00d7 ${rows.length})`;
      const badge = ovCount
        ? `<span class="pill pri">${ovCount} override${ovCount === 1 ? "" : "s"}</span>`
        : (!isBlind && calc.leading ? `<span class="muted small">Best fit: ${esc((calc.tied || [calc.leading]).join(" / "))}</span>` : `<span class="muted small">ACH</span>`);
      let body = `<div class="muted small" style="margin-bottom:10px;">${esc(ACH_LEGEND)}</div>`;
      if (isBlind && !isStrict) {
        body += `<div class="warnbox" style="margin-top:0; margin-bottom:10px;">Note: Light Blind shows the AI's cell scores and reasoning notes, which may hint at the AI's preferred hypothesis. Switch to Strict Blind under <em>More</em> for unanchored scoring.</div>`;
      }
      if (!isBlind) {
        body += `<div class="subbox small" style="margin-bottom:10px;">${esc(plainAchSummary(hyps, calc))}${art.diagnostic_summary ? `<div class="muted" style="margin-top:4px;">${esc(art.diagnostic_summary)}</div>` : ""}</div>`;
      }
      const sensObj = calc.sensitivity || art.sensitivity || null;
      if (!isStrict && sensObj && ((sensObj.pivotal_evidence_refs && sensObj.pivotal_evidence_refs.length) || sensObj.single_group_dominant || (sensObj.pivotal_independence_groups && sensObj.pivotal_independence_groups.length))) {
        const sBits = [];
        if (sensObj.single_group_dominant) sBits.push(`Single-group dominant`);
        if (sensObj.pivotal_evidence_refs && sensObj.pivotal_evidence_refs.length) sBits.push(`Pivotal rows: ${sensObj.pivotal_evidence_refs.join(", ")}`);
        if (sensObj.pivotal_independence_groups && sensObj.pivotal_independence_groups.length) sBits.push(`Pivotal groups: ${sensObj.pivotal_independence_groups.join(", ")}`);
        body += `<div class="warnbox" style="margin-top:0; margin-bottom:10px;"><strong>Sensitivity diagnostic:</strong> ${esc(sBits.join(" \u00b7 "))}</div>`;
      }
      body += `<div class="grid3" style="margin-bottom:12px;">` + hyps.map(hyp => {
        const scCnt = (calc.scoredCounts && calc.scoredCounts[hyp.id]) || 0;
        const hasScored = !isStrict || scCnt > 0;
        const val = isStrict ? (hasScored ? calc.totals[hyp.id] : "-") : (isBlind ? "?" : calc.totals[hyp.id]);
        const isLead = !isBlind && (calc.tied || []).includes(hyp.id);
        return `<div class="subbox" style="${isLead ? "border-color:var(--primary);" : ""}">
          <div class="between"><strong class="mono">${esc(hyp.id)}</strong><strong class="mono tabular" style="font-size:15px;">${esc(val)}</strong></div>
          <div class="small" style="margin-top:3px;">${esc(hyp.label)}</div>
          ${isStrict ? `<div class="muted small tabular" style="margin-top:3px;">Scored ${scCnt}/${rows.length} rows</div>` : ""}
          ${isLead ? `<div class="small" style="color:var(--primary-text); font-weight:600; margin-top:3px;">${(calc.tied || []).length > 1 ? "Tied best fit" : "Best fit"}</div>` : ""}
        </div>`;
      }).join("") + `</div>`;
      if (rows.length) {
        body += `<div class="tbl-wrap" tabindex="0" role="region" aria-label="ACH hypothesis scoring matrix"><table class="ach-tbl" aria-label="ACH matrix"><thead><tr><th scope="col" class="sticky-col">Ev</th><th scope="col">Weight</th>` +
          hyps.map(h => `<th scope="col" class="mono" style="text-align:center;">${esc(h.id)}</th>`).join("") +
          `<th scope="col" class="col-reason">${isStrict ? "Your notes" : "Reasoning"}</th></tr></thead><tbody>`;
        rows.forEach(r => {
          const isZero = r.weight === "zero-circular";
          const grpTag = r.independence_group ? `<div class="muted mono" style="font-size:11.5px;">grp:${esc(r.independence_group)}</div>` : "";
          const ovMeta = (!isBlind && Array.isArray(r.human_overrides) && r.human_overrides.length)
            ? `<div class="muted small" style="margin-top:4px;">Overrides: ${r.human_overrides.map(o => esc(`${o.hypothesis_id}\u2192${o.new_score} (${o.reviewer || "reviewer"}${o.reason ? ": " + o.reason : ""})`)).join("; ")}</div>` : "";
          body += `<tr><th scope="row" class="mono sticky-col"><strong>${esc(r.evidence_ref)}</strong></th><td class="muted">${esc(r.weight)}${grpTag}</td>`;
          hyps.forEach(h => {
            const ck = `${r.evidence_ref}:${h.id}`;
            if (isStrict) {
              const sv = st.scratchScores[ck] || "";
              body += `<td style="text-align:center;"><select ${isZero ? "disabled" : ""} aria-label="Scratch score for ${esc(r.evidence_ref)} against ${esc(h.id)}" data-change-action="scratch-cell" data-ck="${esc(ck)}" data-focus-key="scratch-${esc(ck)}" class="mono">
                <option value="" ${sv === "" ? "selected" : ""}>-</option>
                ${["CC", "C", "N", "I", "II"].map(o => `<option value="${o}" ${sv === o ? "selected" : ""}>${o}</option>`).join("")}
              </select></td>`;
            } else {
              const origAi = (r.scores || {})[h.id] || "N";
              const effBase = (r._effective_scores || r.scores || {})[h.id] || origAi;
              const cur = st.cellOverrides[ck] || effBase;
              const staged = Boolean(st.cellOverrides[ck]);
              body += `<td style="text-align:center;"><select ${isBlind || isZero || meta.is_terminal || isReadOnlyLive() ? "disabled" : ""} aria-label="Score for ${esc(r.evidence_ref)} against ${esc(h.id)}" data-change-action="ach-ovr" data-ck="${esc(ck)}" data-base="${esc(effBase)}" data-focus-key="ach-${esc(ck)}" class="mono" style="${staged ? "border-color:var(--primary); color:var(--primary-text); font-weight:700;" : ""}">
                ${["CC", "C", "N", "I", "II"].map(o => `<option value="${o}" ${cur === o ? "selected" : ""}>${o}</option>`).join("")}
              </select>${!isBlind && cur !== origAi ? `<div class="muted mono" style="font-size:11.5px;">AI: ${esc(origAi)}</div>` : ""}</td>`;
            }
          });
          body += `<td class="muted col-reason">${isStrict ? "<em>Hidden until Step 2</em>" : esc(r.ai_reasoning || "")}${ovMeta}</td></tr>`;
        });
        body += `</tbody></table></div>`;
      }
      if (!isStrict && ovCount) {
        body += `<div class="between small" style="margin-top:10px;"><span style="color:var(--primary-text); font-weight:600;">${ovCount} cell override${ovCount === 1 ? "" : "s"} staged; disposition set to Adjust (Amend).</span><div class="row" style="gap:6px;"><button type="button" class="primary small" data-action="open-weigh-in" data-dec="amend">Review staged override &rarr;</button><button type="button" class="secondary small" data-action="reset-ach">Reset overrides</button></div></div>`;
      }
      return drawerHtml("drawer-ach", title, badge, body, forceDefaultOpen, asSub);
    }

    if (tech === "cluster-diamond") {
      const hdr = isBlind ? "Cluster comparison (Diamond model)" : `Cluster comparison: ${art.relationship_hypothesis || ""}`;
      let body = `<div class="muted small" style="margin-bottom:8px;">Subject: <span class="mono">${esc(art.subject_ref)}</span> vs <span class="mono">${esc((art.compared_against || []).join(", ") || "-")}</span></div>`;
      if (!isBlind && art.diagnostic_summary) body += `<div class="subbox small" style="margin-bottom:10px;">${esc(art.diagnostic_summary)}</div>`;
      body += `<div class="grid2">` + ["adversary", "capability", "infrastructure", "victim"].map(vn => {
        const vo = (art.vertices || {})[vn] || {};
        return `<div class="subbox"><div class="between"><strong>${esc(vn[0].toUpperCase() + vn.slice(1))}</strong><span class="muted small">${isStrict ? "hidden" : esc(vo.alignment || "-")}</span></div><div class="small muted" style="margin-top:4px;">${esc(vo.note || "")}</div>${vo.evidence_refs && vo.evidence_refs.length ? `<div class="row" style="gap:4px; margin-top:6px;">${renderCiteChips(vo.evidence_refs, validEvIds)}</div>` : ""}</div>`;
      }).join("") + `</div>`;
      return drawerHtml("drawer-diamond", hdr, "", body, forceDefaultOpen, asSub);
    }

    if (tech === "chronology") {
      let body = "";
      if (!isBlind && art.diagnostic_summary) body += `<div class="subbox small" style="margin-bottom:10px;">${esc(art.diagnostic_summary)}</div>`;
      if (art.time_basis) body += `<div class="muted small" style="margin-bottom:8px;"><strong>Time basis:</strong> ${esc(art.time_basis)}</div>`;
      body += `<div class="tbl-wrap" tabindex="0" role="region" aria-label="Chronology timeline table"><table aria-label="Chronology events"><thead><tr><th scope="col">ID</th><th scope="col">When</th><th scope="col">Reported</th><th scope="col">Event &amp; Refs</th></tr></thead><tbody>` +
        (art.events || []).map(ev => {
          const et = ev.event_time_end ? `${ev.event_time} \u2192 ${ev.event_time_end}` : (ev.event_time || "unknown");
          const prec = ev.time_precision ? `<span class="muted small">${esc(ev.time_precision)}</span>` : "";
          const phase = ev.actor_or_phase ? `<span class="muted small" style="font-weight:600;">${esc(ev.actor_or_phase)}</span>` : "";
          return `<tr><td class="mono">${esc(ev.id || "-")}</td><td class="mono">${esc(et)}${prec ? `<div>${prec}</div>` : ""}</td><td class="mono muted">${esc(ev.reported_at || "-")}</td><td>${phase ? `<div style="margin-bottom:2px;">${phase}</div>` : ""}${esc(ev.event || "")}${ev.lag_note ? `<div class="muted small">Reporting lag: ${esc(ev.lag_note)}</div>` : ""}${ev.evidence_refs && ev.evidence_refs.length ? `<div class="row" style="gap:4px; margin-top:4px;">${renderCiteChips(ev.evidence_refs, validEvIds)}</div>` : ""}</td></tr>`;
        }).join("") + `</tbody></table></div>`;
      if (Array.isArray(art.timeline_gaps) && art.timeline_gaps.length) {
        body += `<div class="warnbox" style="margin-top:10px;"><strong>Sequence / timeline gaps:</strong><ul style="margin:4px 0 0 18px; padding:0;">${art.timeline_gaps.map(g => `<li>${esc(g)}</li>`).join("")}</ul></div>`;
      }
      return drawerHtml("drawer-chron", `Timeline (${(art.events || []).length} events)`, "", body, forceDefaultOpen, asSub);
    }

    if (tech === "deception-check") {
      const mom = art.mom || {};
      const dims = [
        ["Motive", mom.motive || {}], ["Opportunity", mom.opportunity || {}], ["Means", mom.means || {}],
        ["Past practices", art.pop || {}], ["Source manipulability", art.moses || {}], ["Evidence check", art.eve || {}]
      ];
      const hdr = isBlind ? "Deception & staging check" : `Deception & staging check (${art.overall_deception_likelihood || ""})`;
      let body = "";
      if (art.subject) body += `<div class="muted small" style="margin-bottom:8px;"><strong>Subject:</strong> ${esc(art.subject)}</div>`;
      if (!isBlind && art.diagnostic_summary) body += `<div class="subbox small" style="margin-bottom:10px;">${esc(art.diagnostic_summary)}</div>`;
      body += `<div class="grid2">` + dims.map(([l, d]) =>
        `<div class="subbox"><div class="between"><strong>${esc(l)}</strong><span class="muted small">${isStrict ? "hidden" : esc(d.rating || "-")}</span></div><div class="small muted" style="margin-top:4px;">${esc(d.note || "")}</div>${d.evidence_refs && d.evidence_refs.length ? `<div class="row" style="gap:4px; margin-top:6px;">${renderCiteChips(d.evidence_refs, validEvIds)}</div>` : ""}</div>`
      ).join("") + `</div>`;
      if (!isStrict && Array.isArray(art.indicators_of_deception) && art.indicators_of_deception.length) {
        body += `<div class="warnbox" style="margin-top:10px;"><strong>Indicators of deception:</strong><ul style="margin:4px 0 0 18px; padding:0;">${art.indicators_of_deception.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`;
      }
      return drawerHtml("drawer-decep", hdr, "", body, forceDefaultOpen, asSub);
    }

    if (tech === "scenario-foresight") {
      let body = art.drivers && art.drivers.length ? `<div class="muted small" style="margin-bottom:8px;"><strong>Key drivers:</strong> ${esc(art.drivers.join("; "))}</div>` : "";
      if (isBlind) body += `<div class="muted small" style="margin-bottom:8px;"><em>Labels hidden and order randomized until Step 2.</em></div>`;
      body += `<div class="grid3">` + (art.scenarios || []).map(sc =>
        `<div class="subbox" style="${!isBlind && sc.framing === "baseline" ? "border-color:var(--primary);" : ""}"><div class="between"><strong class="mono">${esc(sc.id)}</strong>${(!isBlind && sc.framing) ? `<span class="${sc.framing === "baseline" ? "pill pri" : "muted small"}">${esc(sc.framing.replace(/-/g, " "))}</span>` : ""}</div><div style="font-weight:600; margin:4px 0;">${esc(sc.label)}</div>${sc.preconditions ? `<div class="small" style="margin-bottom:4px;"><strong>Preconditions:</strong> ${esc(sc.preconditions)}</div>` : ""}<div class="small muted">${esc(sc.implications || "")}</div>${sc.evidence_refs && sc.evidence_refs.length ? `<div class="row" style="gap:4px; margin-top:6px;">${renderCiteChips(sc.evidence_refs, validEvIds)}</div>` : ""}</div>`
      ).join("") + `</div>`;
      return drawerHtml("drawer-scenarios", `Future scenarios (${(art.scenarios || []).length})`, "", body, forceDefaultOpen, asSub);
    }

    if (tech === "devils-advocacy") {
      if (art._blind_hidden) return "";
      const metaBits = [art.executed_by ? `by ${art.executed_by}` : "", art.workpaper_ref ? `workpaper: ${art.workpaper_ref}` : ""].filter(Boolean);
      const body = (metaBits.length ? `<div class="muted small mono" style="margin-bottom:8px;">${esc(metaBits.join(" \u00b7 "))}</div>` : "") +
        `<p style="margin:0 0 10px;">${esc(art.counter_narrative || "")}</p>` +
        ((art.key_weaknesses && art.key_weaknesses.length) ? `<strong>Main weaknesses</strong><ul style="margin:4px 0 10px 18px; padding:0;">${art.key_weaknesses.map(w => `<li>${esc(w)}</li>`).join("")}</ul>` : "") +
        `<div class="subbox small"><strong>What would change the call:</strong> ${esc(art.flip_condition || "")}</div>`;
      return drawerHtml("drawer-da", `Counter-argument against ${art.target_hypothesis_id || "lead"}`, `<span class="muted small">Devil's advocacy</span>`, body, forceDefaultOpen, asSub);
    }

    if (tech === "indicators-signposts") {
      const spList = art.signposts || [];
      const body = (isBlind ? `<div class="muted small" style="margin-bottom:8px;"><em>Direction hidden in Step 1 so it doesn't tip the AI's call.</em></div>` : "") +
        spList.map(sp => {
          const spMeta = [];
          if (!isBlind && sp.direction) spMeta.push(`${sp.direction}${sp.target_hypothesis_id ? ` \u2192 ${sp.target_hypothesis_id}` : ""}`);
          if (!isBlind && sp.status) spMeta.push(sp.status);
          if (!isBlind && sp.owner) spMeta.push(`owner: ${sp.owner}`);
          return `<div class="subbox" style="margin-bottom:6px;">
          <div class="row" style="gap:6px; margin-bottom:3px;">
            <strong class="mono">${esc(sp.id)}</strong>
            ${spMeta.length ? `<span class="muted small">${esc(spMeta.join(" \u00b7 "))}</span>` : ""}
          </div>
          <div>${esc(sp.observable || "")}</div>
          ${sp.query_or_monitor_ref ? `<div class="muted mono small" style="margin-top:4px; overflow-wrap:anywhere;">Monitor: ${esc(sp.query_or_monitor_ref)}</div>` : ""}
          ${!isBlind && sp.action_if_triggered ? `<div class="small" style="margin-top:4px;"><strong>If triggered:</strong> ${esc(sp.action_if_triggered)}</div>` : ""}
        </div>`;
        }).join("");
      return drawerHtml("drawer-signposts", `What to watch next (${spList.length} signpost${spList.length === 1 ? "" : "s"})`, "", body, forceDefaultOpen, asSub);
    }
    return "";
  }

  function renderKacSection(rec, art, meta, st, isBlind, isStrict) {
    if (isStrict) return "";
    const assumps = art.assumptions || [];
    const upstreamAssumps = (rec.links || []).filter(lk => lk && lk.target_type === "assumption" && lk.target_id);
    if (!assumps.length && !upstreamAssumps.length) return "";
    const highCount = assumps.filter(a => a.fragility === "high").length;
    const totalCount = assumps.length + upstreamAssumps.length;
    const ovCount = Object.keys(st.kacOverrides).length;
    const showKacChecks = shouldShowKacChecks(meta, st, isBlind, isStrict, false, isReadOnlyLive());
    const showStatusSelect = !isBlind && !meta.is_terminal && (st.weighInOpen || ovCount > 0);
    let helperNote = "";
    if (showKacChecks) {
      if (!isBlind && isStrictProfile(meta) && highCount > 0) {
        helperNote = "Tick assumptions you reviewed for this Endorse/Amend review. All high-risk assumptions are required to endorse this high-stakes assessment.";
      } else if (isBlind) {
        helperNote = "Optional: tick assumptions you reviewed to include them in your review record.";
      } else {
        helperNote = "Tick assumptions you reviewed to record them in this Endorse/Amend review.";
      }
    }
    const reqNote = helperNote ? `<div class="muted small" style="margin-bottom:10px;">${esc(helperNote)}</div>` : "";
    let body = reqNote + assumps.map(a => {
      const isHigh = a.fragility === "high";
      const checked = st.reviewedKac.has(a.id);
      const curSt = st.kacOverrides[a.id] || a.status || "unverified";
      return `<div class="ev-item ${showKacChecks && checked ? "checked" : ""}" style="${showKacChecks && isHigh && !checked ? "border-color:var(--warning);" : ""}">
        ${showKacChecks ? `<input type="checkbox" ${checked ? "checked" : ""} aria-label="Mark assumption ${esc(a.id)} reviewed" data-change-action="toggle-kac" data-kac="${esc(a.id)}" data-kac-chk="${esc(a.id)}" data-high-risk="${isHigh ? "1" : "0"}" />` : ""}
        <div class="ev-body">
          <div class="between" style="gap:6px;">
            <div class="row" style="gap:6px;">
              <strong class="mono">${esc(a.id)}</strong>
              ${isHigh ? `<span class="pill warn">High risk</span>` : `<span class="muted small">${esc(a.fragility + " risk")}</span>`}
              ${!showStatusSelect && !isBlind ? `<span class="muted small">&middot; ${esc(curSt)}</span>` : ""}
            </div>
            <div class="row" style="gap:6px;">
              <button type="button" class="ghost small" style="padding:2px 6px;" data-action="jump-blast" data-target="${esc(meta.assessment_id)}#${esc(a.id)}">Impact &#8599;</button>
              ${showStatusSelect ? `<select class="small" ${isReadOnlyLive() ? "disabled" : ""} aria-label="Status for assumption ${esc(a.id)}" data-change-action="kac-ovr" data-kac="${esc(a.id)}" data-base="${esc(a.status || "unverified")}" data-focus-key="kac-${esc(a.id)}">
                ${meta.assumption_statuses.map(sv => `<option value="${esc(sv)}" ${curSt === sv ? "selected" : ""}>${esc(sv)}</option>`).join("")}
              </select>` : ""}
            </div>
          </div>
          <div style="margin-top:4px;">${esc(a.statement)}</div>
          ${!isBlind && a.impact_if_wrong ? `<div class="muted small" style="margin-top:4px;"><em>If wrong:</em> ${esc(a.impact_if_wrong)}</div>` : ""}
        </div>
      </div>`;
    }).join("");
    if (!isBlind && upstreamAssumps.length) {
      body += `<div class="muted small" style="font-weight:600; margin:10px 0 6px;">Linked upstream assumptions</div>` +
        upstreamAssumps.map(u => {
          const checked = st.reviewedKac.has(u.target_id);
          return `<div class="ev-item ${showKacChecks && checked ? "checked" : ""}">
            ${showKacChecks ? `<input type="checkbox" ${checked ? "checked" : ""} aria-label="Mark linked assumption ${esc(u.target_id)} reviewed" data-change-action="toggle-kac" data-kac="${esc(u.target_id)}" data-kac-chk="${esc(u.target_id)}" data-high-risk="0" />` : ""}
            <div class="ev-body"><div class="between"><span class="mono"><strong>${esc(u.target_id)}</strong> <span class="muted small">${esc(u.relationship)}</span></span><button type="button" class="ghost small" style="padding:2px 6px;" data-action="jump-blast" data-target="${esc(u.target_id)}">Impact &#8599;</button></div>${u.note ? `<div class="muted small" style="margin-top:3px;">${esc(u.note)}</div>` : ""}</div>
          </div>`;
        }).join("");
    }
    if (!isBlind && ovCount) {
      body += `<div class="between small" style="margin-top:8px;"><span style="color:var(--primary-text); font-weight:600;">${ovCount} assumption override${ovCount === 1 ? "" : "s"} staged.</span><button type="button" class="secondary small" data-action="reset-kac">Reset assumption overrides</button></div>`;
    }
    const rightBadge = `<span id="kacDrawerMeta" class="row" style="gap:4px;">${formatKacDrawerMeta(assumps, upstreamAssumps, st, showKacChecks)}</span>`;
    return drawerHtml("drawer-kac", `Key assumptions (${totalCount})`, rightBadge, body, false);
  }

  function getBlindOptions(rec, meta) {
    const sats = rec.sat_artifacts || [];
    const dc = rec.decision_context || {};
    const blindPaths = Array.isArray(dc.blind_paths) ? dc.blind_paths : [];
    const haltOpt = {
      id: "halt",
      title: "Insufficient evidence: halt / collect more",
      desc: "Pause making a definitive call until key collection gaps are closed.",
      skipLikelihood: true
    };

    const achArt = sats.find(a => a.technique === "ach" && Array.isArray(a.hypotheses) && a.hypotheses.length);
    if (achArt) {
      const opts = achArt.hypotheses.map(h => ({
        id: h.id,
        title: `${h.id}: ${h.label}`,
        desc: "" // Symmetric: do not telegraph which hypothesis is null/alternative.
      }));
      opts.push({
        id: "tied",
        title: "Tied / evidence cannot separate top explanations",
        desc: "Available evidence fits more than one option equally well."
      });
      opts.push(haltOpt);
      return {
        kind: "ach",
        prompt: "Which explanation best fits the evidence you checked?",
        options: opts
      };
    }

    const scArt = sats.find(a => a.technique === "scenario-foresight" && Array.isArray(a.scenarios) && a.scenarios.length);
    if (scArt) {
      const opts = scArt.scenarios.map(sc => ({
        id: sc.id,
        title: `${sc.id}: ${sc.label}`,
        desc: sc.implications || sc.preconditions || ""
      }));
      opts.push(haltOpt);
      return {
        kind: "scenario",
        prompt: "Which future scenario looks most likely as your baseline?",
        options: opts
      };
    }

    if (blindPaths.length >= 2) {
      const opts = blindPaths.map((bp, i) => ({
        id: `path-${i}`,
        title: bp.label,
        desc: bp.text || ""
      }));
      opts.push(haltOpt);
      return {
        kind: "paths",
        prompt: "Which decision path does the evidence support?",
        options: opts
      };
    }

    return {
      kind: "free",
      prompt: "Write your independent conclusion (at least 10 characters):",
      options: []
    };
  }

  function quoteArg(val, shell) {
    const clean = String(val === null || val === undefined ? "" : val).replace(/[\r\n]+/g, " ").trim();
    if (shell === "powershell") {
      return `'${clean.replace(/'/g, "''")}'`;
    }
    return `'${clean.replace(/'/g, "'\\''")}'`;
  }

  function blindCallSummaryText(st) {
    const parts = [];
    if (st.blindChoiceLabel) parts.push(st.blindChoiceLabel);
    if (!st.blindChoiceSkipLikelihood && st.blindPhia) parts.push(st.blindPhia);
    if (!st.blindChoiceSkipLikelihood && st.blindConf) parts.push(`${st.blindConf} conf`);
    if (st.blindCall) parts.push(st.blindCall);
    return parts.join(", ");
  }

  function buildCliCommand(meta, st) {
    const q = v => quoteArg(v, shellKind);
    const parts = ["python scripts/cti_assess.py review", q(meta.path), "--decision", q(st.decision), "--reviewer", q(st.reviewer || "analyst:you")];
    const blindSummary = blindCallSummaryText(st);
    const ratRaw = (st.revealedViaGate && blindSummary && st.rationale && !st.rationale.includes(blindSummary))
      ? `Blind call: ${blindSummary} | ${st.rationale}`
      : (st.rationale || (blindSummary ? `Blind call: ${blindSummary}` : "Reviewed evidence and assumptions."));
    parts.push("--rationale", q(ratRaw));
    if (st.decision === "endorse" || st.decision === "amend") {
      if (st.verifiedEv.size) parts.push("--verified-evidence", q(Array.from(st.verifiedEv).join(",")));
      if (st.reviewedKac.size) parts.push("--reviewed-assumptions", q(Array.from(st.reviewedKac).join(",")));
      if (st.altConsidered) parts.push("--alternative-considered", q(st.altConsidered));
      if (st.unanchored) parts.push("--unanchored", "--blind-mode", q(st.blindMode));
    }
    if (st.clearance) parts.push("--clearance", q(st.clearance));
    if (st.decision === "amend") {
      if (st.amendPhia) parts.push("--phia", q(st.amendPhia));
      if (st.amendConf) parts.push("--confidence", q(st.amendConf));
      if (st.amendClaimStmt) parts.push("--claim-statement", q(st.amendClaimStmt));
      Object.entries(st.cellOverrides).forEach(([k, v]) => parts.push("--cell-override", q(`${k}=${v}`)));
      Object.entries(st.kacOverrides).forEach(([k, v]) => parts.push("--assumption-override", q(`${k}=${v}`)));
    }
    return parts.join(" ");
  }

  function favorsAlternativePath(prob, outcome) {
    if (outcome === "falsified") return true;
    if (outcome === "confirmed") return false;
    return prob === "remote-chance" || prob === "highly-unlikely" || prob === "unlikely";
  }

  function resolveDecisionActions(dc, isGap, prob, outcome) {
    const useAltPrimary = !isGap && favorsAlternativePath(prob, outcome) && Boolean(dc && dc.if_alternative_holds);
    const primaryActLabel = (isGap && dc && dc.interim_posture)
      ? "Safe interim action"
      : (!useAltPrimary && dc && dc.interim_posture && !dc.if_leading_holds ? "Safe interim action" : "Recommended action");
    const primaryActText = (isGap && dc && dc.interim_posture)
      ? dc.interim_posture
      : (useAltPrimary ? dc.if_alternative_holds : ((dc && dc.if_leading_holds) || (dc && dc.interim_posture) || ""));
    const extraRows = [];
    if (dc && dc.interim_posture && !isGap && (useAltPrimary || dc.if_leading_holds)) {
      extraRows.push({ label: "Interim posture", text: dc.interim_posture });
    } else if (dc && dc.interim_posture && dc.if_leading_holds && isGap) {
      extraRows.push({ label: "If leading path holds", text: dc.if_leading_holds });
    }
    if (useAltPrimary) {
      if (dc && dc.if_leading_holds) {
        extraRows.push({ label: "If claim holds", text: dc.if_leading_holds });
      }
    } else if (dc && dc.if_alternative_holds) {
      extraRows.push({ label: "If alternative holds", text: dc.if_alternative_holds });
    }
    const secondarySummary = useAltPrimary
      ? ((dc && dc.if_leading_holds) ? "If claim holds" : "Additional posture details")
      : ((dc && dc.if_alternative_holds) ? "If alternative holds" : "Additional posture details");
    return { primaryActLabel, primaryActText, extraRows, secondarySummary };
  }

  function computeBlindAgreement(rec, meta, st) {
    const j = rec.judgment || {};
    const aiJ = j.ai_judgment || j.effective_judgment || {};
    const sats = rec.sat_artifacts || [];
    const dc = rec.decision_context || {};
    const aiPhia = aiJ.estimative_probability || null;
    const aiConf = aiJ.analytic_confidence || null;

    let aiSummaryLabel = "";
    let optionMatch = null; // true | false | "partial" | null

    if (meta.status === "collection-gap") {
      aiSummaryLabel = "Halted: missing decisive evidence";
      optionMatch = st.blindChoice === "halt";
    } else {
      const achArt = sats.find(a => a.technique === "ach");
      const scArt = sats.find(a => a.technique === "scenario-foresight");
      if (achArt && Array.isArray(achArt.hypotheses)) {
        let tied = (achArt.sensitivity && Array.isArray(achArt.sensitivity.tied_leading_hypothesis_ids) && achArt.sensitivity.tied_leading_hypothesis_ids.length > 1)
          ? achArt.sensitivity.tied_leading_hypothesis_ids : null;
        if (!tied) {
          const scored = achArt.hypotheses.filter(h => typeof h.inconsistency_score === "number");
          if (scored.length > 1) {
            const minS = Math.min(...scored.map(h => h.inconsistency_score));
            const minIds = scored.filter(h => h.inconsistency_score === minS).map(h => h.id);
            if (minIds.length > 1) tied = minIds;
          }
        }
        const closeCall = Boolean(achArt.sensitivity && achArt.sensitivity.close_call);
        if (tied) {
          aiSummaryLabel = `Tied: ${tied.join(" & ")}`;
          optionMatch = (st.blindChoice === "tied" || tied.includes(st.blindChoice));
        } else {
          const leadH = achArt.hypotheses.find(h => h.id === achArt.leading_hypothesis_id);
          aiSummaryLabel = leadH ? `${leadH.id}: ${leadH.label}` : (achArt.leading_hypothesis_id || "");
          if (achArt.leading_hypothesis_id && st.blindChoice === achArt.leading_hypothesis_id) optionMatch = true;
          else if (st.blindChoice === "tied" && closeCall) optionMatch = "partial";
          else optionMatch = false;
        }
      } else if (scArt && Array.isArray(scArt.scenarios)) {
        const baseSc = scArt.scenarios.find(s => s.framing === "baseline");
        if (baseSc) {
          aiSummaryLabel = `Baseline - ${baseSc.id}: ${baseSc.label}`;
          optionMatch = st.blindChoice === baseSc.id;
        }
      } else if (meta.blind_path_map && typeof meta.blind_path_map.leading_index === "number" && /^path-[01]$/.test(st.blindChoice || "")) {
        const pickedIdx = Number(st.blindChoice.split("-")[1]);
        const useAlt = favorsAlternativePath(aiPhia, null) && typeof meta.blind_path_map.alternative_index === "number" && Boolean(dc.if_alternative_holds);
        const targetIdx = useAlt ? meta.blind_path_map.alternative_index : meta.blind_path_map.leading_index;
        const targetText = useAlt ? dc.if_alternative_holds : (dc.if_leading_holds || "");
        const targetLetter = targetIdx === 0 ? "Decision Path A" : "Decision Path B";
        aiSummaryLabel = `${targetLetter}: ${trunc(targetText, 90)}`;
        optionMatch = pickedIdx === targetIdx;
      } else if (st.blindChoice === "halt") {
        optionMatch = false;
      }
    }

    const phiaSame = !st.blindChoiceSkipLikelihood && aiPhia && st.blindPhia && (aiPhia === st.blindPhia);
    const confSame = !st.blindChoiceSkipLikelihood && (!aiConf || !st.blindConf || aiConf === st.blindConf);
    let badge = "Comparison ready";
    let tone = "pri";
    let detail = "Compare your independent call against the AI conclusion and choose how to proceed.";

    if (optionMatch === true && (st.blindChoiceSkipLikelihood || ((phiaSame || !aiPhia) && confSame))) {
      badge = "Aligned";
      tone = "ok";
      detail = "You and the AI reached the same main call.";
    } else if (optionMatch === true && !phiaSame && aiPhia) {
      badge = "Partially aligned";
      tone = "warn";
      detail = `Same pick, different likelihood (you: ${plainPhia(st.blindPhia)}; AI: ${plainPhia(aiPhia)}).`;
    } else if (optionMatch === true && !confSame) {
      badge = "Partially aligned";
      tone = "warn";
      detail = `Same pick, different confidence (you: ${st.blindConf}; AI: ${aiConf}).`;
    } else if (optionMatch === "partial") {
      badge = "Partially aligned";
      tone = "warn";
      detail = "You marked the top hypotheses tied on a close-call matrix; inspect the sensitivity note below.";
    } else if (optionMatch === false) {
      badge = "Divergent";
      tone = "warn";
      detail = "You picked a different option than the AI; review the evidence and reasoning below before deciding.";
    } else if (aiPhia && st.blindPhia) {
      if (aiPhia === st.blindPhia && confSame) {
        badge = "Aligned on likelihood";
        tone = "ok";
        detail = `Both rated ${plainPhia(aiPhia)}. Compare your chosen path against the AI's recommended action below.`;
      } else {
        badge = "Different rating";
        tone = "warn";
        detail = `You rated ${plainPhia(st.blindPhia)} (${st.blindConf || "-"}); AI rated ${plainPhia(aiPhia)} (${aiConf || "-"}).`;
      }
    }

    return { badge, tone, detail, aiSummaryLabel, aiPhia, aiConf };
  }

  function updateStickyBar() {
    const bar = document.getElementById("stickyBar");
    if (currentTab !== "workbench" || !activePayload) { bar.classList.add("hidden"); updateChromeVars(); return; }
    const meta = activePayload.meta;
    const rec = activePayload.record;
    const st = getState(meta);
    if (meta.is_terminal || st.view === "consumer") { bar.classList.add("hidden"); updateChromeVars(); return; }

    if (st.stage === 1) {
      const optsInfo = getBlindOptions(rec, meta);
      const okEv = st.verifiedEv.size >= 1;
      const hasOptionList = optsInfo.options.length > 0;
      const okChoice = hasOptionList ? Boolean(st.blindChoice) : (st.blindCall.trim().length >= 10);
      const okRate = st.blindChoiceSkipLikelihood || (Boolean(st.blindPhia) && Boolean(st.blindConf));
      const altLen = st.altConsidered.trim().length;
      const okAlt = altLen === 0 || (altLen >= 10 && altLen <= 300);
      const ready = okEv && okChoice && okRate && okAlt;
      bar.innerHTML = `<div class="chk-row" role="status" aria-live="polite">
        <button type="button" class="chk-btn chk-item ${okEv ? "done" : ""}" data-action="jump-chk" data-chk="ev">${okEv ? "\u2713" : "\u25cb"} 1+ source (${st.verifiedEv.size})</button>
        <button type="button" class="chk-btn chk-item ${okChoice ? "done" : ""}" data-action="jump-chk" data-chk="choice">${okChoice ? "\u2713" : "\u25cb"} ${hasOptionList ? "Option picked" : `Answer (${st.blindCall.trim().length}/10+)`}</button>
        <button type="button" class="chk-btn chk-item ${okRate ? "done" : ""}" data-action="jump-chk" data-chk="rate">${okRate ? "\u2713" : "\u25cb"} ${st.blindChoiceSkipLikelihood ? "Halt confirmed" : "Likelihood & conf"}</button>
        ${(altLen > 0 && !okAlt) ? `<button type="button" class="chk-btn chk-item" data-action="jump-chk" data-chk="alt">\u25cb Competing note (${altLen}/10+ or clear)</button>` : ""}
      </div>
      <button type="button" class="primary" ${ready ? "" : 'aria-disabled="true"'} data-action="complete-s1" data-ready="${ready ? "1" : "0"}">Reveal AI Draft &rarr;</button>`;
      bar.classList.remove("hidden");
      updateChromeVars();
      return;
    }

    const isStatic = BOOT.mode === "static";
    const ro = BOOT.read_only;
    if (!st.weighInOpen) {
      const leftHint = (ro && !isStatic)
        ? `<span class="muted small">${esc(readOnlyFooterCopy())}</span>`
        : `<span class="muted small">Weigh in:</span>`;
      const isGap = meta.status === "collection-gap";
      bar.innerHTML = `<div class="row" style="gap:8px;">${leftHint}</div>
        <div class="row" style="gap:6px;">
          ${!isGap ? `<button type="button" class="primary" data-action="open-weigh-in" data-dec="endorse">Agree (Endorse)</button>` : ""}
          <button type="button" class="${isGap ? "primary" : "secondary"}" data-action="open-weigh-in" data-dec="amend">Adjust (Amend)</button>
          <button type="button" class="secondary" data-action="open-weigh-in" data-dec="defer">Park (Defer)</button>
        </div>`;
      bar.classList.remove("hidden");
      updateChromeVars();
      return;
    }

    const kacArt = (rec.sat_artifacts || []).find(a => a.technique === "kac");
    const highKacs = kacArt ? (kacArt.assumptions || []).filter(a => a.fragility === "high") : [];
    const missingHigh = (st.decision === "endorse" && isStrictProfile(meta))
      ? highKacs.filter(a => !st.reviewedKac.has(a.id)) : [];
    const needsEv = st.decision === "endorse" || st.decision === "amend";
    const okEv = !needsEv || st.verifiedEv.size >= 1;
    const okRat = Boolean(st.rationale.trim());
    const okKac = missingHigh.length === 0;
    const altLen = st.altConsidered.trim().length;
    const okAlt = !needsEv || altLen === 0 || (altLen >= 10 && altLen <= 300);
    const canSave = okEv && okRat && okKac && okAlt && !ro;

    let statusHtml = `<div class="chk-row" role="status" aria-live="polite">`;
    if (ro && !isStatic) {
      statusHtml += `<span style="color:var(--warning); font-weight:600;">${esc(readOnlyFooterCopy())}</span>`;
    } else {
      if (needsEv) statusHtml += `<button type="button" class="chk-btn chk-item ${okEv ? "done" : ""}" data-action="jump-chk" data-chk="ev">${okEv ? "\u2713" : "\u25cb"} 1+ source (${st.verifiedEv.size})</button>`;
      if (highKacs.length && st.decision === "endorse" && isStrictProfile(meta)) {
        statusHtml += `<button type="button" class="chk-btn chk-item ${okKac ? "done" : ""}" data-action="jump-chk" data-chk="kac">${okKac ? "\u2713" : "\u25cb"} High-risk KAC (${highKacs.length - missingHigh.length}/${highKacs.length})</button>`;
      }
      if (needsEv && altLen > 0 && !okAlt) statusHtml += `<button type="button" class="chk-btn chk-item" data-action="jump-chk" data-chk="alt">\u25cb Competing note (${altLen}/10+ or clear)</button>`;
      statusHtml += `<button type="button" class="chk-btn chk-item ${okRat ? "done" : ""}" data-action="jump-chk" data-chk="rat">${okRat ? "\u2713" : "\u25cb"} Rationale</button>`;
    }
    statusHtml += `</div>`;

    const actionHtml = isStatic
      ? `<div class="row"><button type="button" class="ghost small" data-action="close-weigh-in">Collapse</button><button type="button" class="secondary small" data-action="copy-cli">Copy CLI</button><button type="button" class="primary small" data-action="download-patch">Download Draft Patch</button></div>`
      : `<div class="row"><button type="button" class="ghost small" data-action="close-weigh-in">Collapse</button><button type="button" class="primary small" ${ro ? "disabled" : (canSave ? "" : 'aria-disabled="true"')} data-action="submit-review">Save (${esc(st.decision[0].toUpperCase() + st.decision.slice(1))})</button></div>`;
    bar.innerHTML = statusHtml + actionHtml;
    bar.classList.remove("hidden");
    updateChromeVars();
  }

  function renderLifecycleControls(meta, st) {
    if (BOOT.mode !== "live") return "";
    const ro = isReadOnlyLive();
    const effOpts = meta.reasoning_effort_options || ["none", "low", "medium", "high", "max"];
    const srcOpts = meta.model_source_options || ["runtime", "user-declared", "self-reported"];
    const execOpts = meta.execution_mode_options || ["isolated-subagents", "single-context", "api-pipeline", "human-only"];
    let subHtml = "";
    if (st.lcOpen === "supersede") {
      subHtml = `<div class="subbox" style="margin-top:10px;">
        <div class="small" style="font-weight:600; margin-bottom:8px;">Start version ${meta.version + 1}</div>
        <div class="grid2">
          <div class="field"><label for="lcRat">Reason *</label><input id="lcRat" type="text" data-input-action="lc" data-lc-field="lcRat" value="${esc(st.lcRat)}" placeholder="New evidence or dependency update" /></div>
          <div class="field"><label for="lcRev">Reviewer *</label><input id="lcRev" type="text" class="mono" data-input-action="lc" data-lc-field="lcRev" value="${esc(st.lcRev)}" /></div>
        </div>
        <div class="grid2" style="margin-top:8px;">
          <div class="field"><label for="lcModel">Model for v${meta.version + 1} (optional)</label><input id="lcModel" type="text" class="mono" list="modelSuggestions" data-input-action="lc" data-lc-field="lcModel" value="${esc(st.lcModel)}" placeholder="Leave blank to clear" /></div>
          <div class="field"><label for="lcEffort">Reasoning effort (optional)</label><select id="lcEffort" data-change-action="lc" data-lc-field="lcEffort"><option value="">(clear / unset)</option>${effOpts.map(v => `<option value="${esc(v)}" ${st.lcEffort === v ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></div>
          <div class="field"><label for="lcModelSrc">Model source (optional)</label><select id="lcModelSrc" data-change-action="lc" data-lc-field="lcModelSrc"><option value="">(auto)</option>${srcOpts.map(v => `<option value="${esc(v)}" ${st.lcModelSrc === v ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></div>
          <div class="field"><label for="lcExecMode">Execution mode (optional)</label><select id="lcExecMode" data-change-action="lc" data-lc-field="lcExecMode"><option value="">(clear / unset)</option>${execOpts.map(v => `<option value="${esc(v)}" ${st.lcExecMode === v ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></div>
        </div>
        <div class="row small muted" style="margin-top:8px; gap:14px;">
          <label class="row" style="gap:6px; cursor:pointer;"><input type="checkbox" data-change-action="lc-chk" data-lc-field="lcKeepProv" ${st.lcKeepProv ? "checked" : ""} /> Keep model provenance</label>
          <label class="row" style="gap:6px; cursor:pointer;"><input type="checkbox" data-change-action="lc-chk" data-lc-field="lcKeepVerified" ${st.lcKeepVerified ? "checked" : ""} /> Keep verified evidence flags</label>
        </div>
        ${st.lcFeedback ? `<div class="${st.lcFeedback.kind === "err" ? "errbox" : "warnbox"}" role="alert">${esc(st.lcFeedback.text)}</div>` : ""}
        <div class="row" style="margin-top:8px; justify-content:flex-end;">
          <button type="button" class="secondary small" data-action="lc-open" data-lc="">Cancel</button>
          <button type="button" class="primary small" ${ro ? "disabled" : ""} data-action="do-supersede">Create v${meta.version + 1}</button>
        </div>
      </div>`;
    } else if (st.lcOpen === "resolve") {
      subHtml = `<div class="subbox" style="margin-top:10px;">
        <div class="small" style="font-weight:600; margin-bottom:8px;">Record real-world outcome</div>
        <div class="grid2">
          <div class="field"><label for="lcOut">Outcome</label><select id="lcOut" data-change-action="lc" data-lc-field="lcOut">
            <option value="confirmed" ${st.lcOut === "confirmed" ? "selected" : ""}>Confirmed</option>
            <option value="falsified" ${st.lcOut === "falsified" ? "selected" : ""}>Falsified</option>
            <option value="prevented-by-action" ${st.lcOut === "prevented-by-action" ? "selected" : ""}>Prevented by action</option>
            <option value="indeterminate" ${st.lcOut === "indeterminate" ? "selected" : ""}>Indeterminate</option>
          </select></div>
          <div class="field"><label for="lcNote">Note *</label><input id="lcNote" type="text" data-input-action="lc" data-lc-field="lcNote" value="${esc(st.lcNote)}" placeholder="What happened?" /></div>
        </div>
        <label class="row small muted" style="margin-top:8px; gap:6px; cursor:pointer;"><input type="checkbox" data-change-action="lc-chk" data-lc-field="lcForce" ${st.lcForce ? "checked" : ""} /> Force resolution (allow unreviewed / overwrite existing outcome)</label>
        ${st.lcFeedback ? `<div class="${st.lcFeedback.kind === "err" ? "errbox" : "warnbox"}" role="alert">${esc(st.lcFeedback.text)}</div>` : ""}
        <div class="row" style="margin-top:8px; justify-content:flex-end;">
          <button type="button" class="secondary small" data-action="lc-open" data-lc="">Cancel</button>
          <button type="button" class="primary small" ${ro ? "disabled" : ""} data-action="do-resolve">Save outcome</button>
        </div>
      </div>`;
    }
    const downNote = (st.lastDownstream && st.lastDownstream.length)
      ? `<div class="warnbox" style="margin-top:10px;">Downstream dependents of prior version: <span class="mono">${esc(st.lastDownstream.join(", "))}</span> <button type="button" class="secondary small" style="margin-left:6px;" data-action="jump-blast" data-target="${esc(meta.assessment_id)}">Inspect in Graph &rarr;</button></div>` : "";
    return `<div class="card-divider">
      <div class="muted small" style="font-weight:600; margin-bottom:6px;">Lifecycle</div>
      <div class="row" style="gap:6px;">
        ${!meta.is_terminal ? `<button type="button" class="secondary small" ${ro ? "disabled" : ""} data-action="do-start-review">Claim (in-review)</button>` : ""}
        <button type="button" class="secondary small" ${ro ? "disabled" : ""} data-action="lc-open" data-lc="supersede">New version (v${meta.version + 1})</button>
        <button type="button" class="secondary small" ${ro ? "disabled" : ""} data-action="lc-open" data-lc="resolve">Record outcome</button>
      </div>
      ${ro ? `<div class="muted small" style="margin-top:6px;">${esc(readOnlyFooterCopy())}</div>` : ""}${subHtml}${downNote}
    </div>`;
  }

  function renderWorkbench() {
    const root = document.getElementById("viewWorkbench");
    if (lastError) {
      root.innerHTML = `<div class="card err" role="alert"><strong>Could not load assessment</strong><div class="small" style="margin-top:4px;">${esc(lastError)}</div></div>`;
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
    const nowMs = Date.now();

    const overdue = !isBlind && !isConsumer && meta.review_by && !INACTIVE_STATUSES.has(meta.status) && !isNaN(Date.parse(meta.review_by)) && Date.parse(meta.review_by) < nowMs;
    const qCount = (meta.quorum_reviewers || []).length;
    const quietHeadMeta = [];
    if (!isConsumer) quietHeadMeta.push(TIER_PLAIN[meta.tier] || "Standard");
    if (claim.type) quietHeadMeta.push(claim.type.replace(/-/g, " "));
    const govAlertPills = [];
    if (!isBlind && !isConsumer) {
      if (overdue) govAlertPills.push(`<span class="pill err">Overdue: ${esc(String(meta.review_by).slice(0, 10))}</span>`);
      if (meta.quorum_required > 1) {
        govAlertPills.push(`<span class="pill ${qCount >= meta.quorum_required ? "ok" : "warn"}" title="Post-flag substantive reviewers: ${esc((meta.quorum_reviewers || []).join(", ") || "none")}">Quorum ${qCount}/${meta.quorum_required}</span>`);
      }
      if (meta.blind_audit_sample) govAlertPills.push(`<span class="pill pri">Blind audit sample</span>`);
      if (meta.dissemination_clearance && meta.dissemination_clearance !== "internal-draft") {
        govAlertPills.push(`<span class="pill">${esc(meta.dissemination_clearance)}</span>`);
      }
    }
    let html = `<div class="meta-head">
      <div class="row" style="gap:8px;">
        <span class="mono" style="font-size:15px; font-weight:700;">${esc(meta.assessment_id)}${meta.version > 1 ? ` v${meta.version}` : ""}</span>
        ${isBlind ? `<span class="pill pri">Blind review</span>` : (isConsumer ? `<span class="pill pri">Stakeholder Brief</span>` : `<span class="pill ${statusTone(meta.status)}">${esc(plainStatus(meta.status))}</span>`)}
        ${quietHeadMeta.length ? `<span class="muted small">${esc(quietHeadMeta.join(" \u00b7 "))}</span>` : ""}
      </div>
      ${govAlertPills.length ? `<div class="row" style="gap:6px;">${govAlertPills.join("")}</div>` : ""}
    </div>`;

    if (isConsumer) {
      html += `<div class="step-banner no-print">
        <span><strong>Stakeholder Brief View</strong> - clean summary ready to share or print.</span>
        <div class="row" style="gap:6px;">
          <button type="button" class="secondary small" data-action="print-brief">Print / Save PDF</button>
          <button type="button" class="secondary small" data-action="copy-brief">Copy Brief</button>
          ${canUseView("full") ? `<button type="button" class="primary small" data-action="menu" data-menu-act="view" data-menu-arg="full">Exit to Full Audit</button>` : ""}
        </div>
      </div>`;
    }

    if (!isBlind && !isConsumer && meta.status === "needs-review") {
      html += `<div class="step-banner warn"><span><strong>Needs re-check:</strong> ${esc(meta.latest_needs_review_reason || "Flagged for follow-up review (see Audit & lifecycle).")}</span></div>`;
    }
    if (!isBlind && !isConsumer && meta.is_terminal) {
      html += `<div class="step-banner"><span><strong>Locked (${esc(plainStatus(meta.status))}):</strong> This version is terminal and cannot be reviewed again. Open <em>Audit, provenance &amp; lifecycle</em> below to create a new version.</span></div>`;
    }

    if (st.stage === 1 && !meta.is_terminal) {
      const blindModeLbl = `${isStrict ? "Strict blind" : "Light blind"}${st.sawLightBlind && isStrict ? " (light-blind viewed)" : ""}`;
      html += `<div class="card">
        <div class="between" style="margin-bottom:6px;">
          <h2 class="step-kicker" style="margin:0;">1. The Question &middot; Step 1 of 2</h2>
          <span class="muted small">${esc(blindModeLbl)} &middot; <button type="button" class="ghost small" style="color:var(--primary-text); padding:0 2px; text-decoration:underline;" data-action="tab" data-tab="guide">How this works</button></span>
        </div>
        <h1 class="question-title">${esc(claim.question || meta.assessment_id)}</h1>
        <div class="muted small">
          ${claim.scope ? `<span>${esc(claim.scope)}</span>` : ""}
          ${claim.timeframe ? `<span> &middot; ${esc(claim.timeframe)}</span>` : ""}
          ${(dc.consumers && dc.consumers.length) ? `<span> &middot; For: ${esc(dc.consumers.join(", "))}</span>` : ""}
          ${(dc.requirement_ids && dc.requirement_ids.length) ? `<span> &middot; PIRs: ${esc(dc.requirement_ids.join(", "))}</span>` : ""}
        </div>`;
      if (dc.decision_at_stake) {
        html += `<div class="card-divider">
          <div class="small" style="font-weight:600; margin-bottom:6px;">Decision: ${esc(dc.decision_at_stake)}</div>`;
        if (dc.blind_paths && dc.blind_paths.length) {
          html += `<div class="grid2">` + dc.blind_paths.map(bp =>
            `<div class="subbox small"><strong>${esc(bp.label)}</strong><div style="margin-top:3px;">${esc(bp.text)}</div></div>`
          ).join("") + `</div><div class="muted small" style="margin-top:6px;"><em>Path order A/B is randomized until Step 2.</em></div>`;
        }
        html += `</div>`;
      }
      if (!isStrict && dc.interim_posture) {
        html += `<div class="warnbox"><strong>Safe interim action:</strong> ${esc(dc.interim_posture)}</div>`;
      }
      if (rec.collection_gaps && rec.collection_gaps.length) {
        const blindGapList = `<ul style="margin:4px 0 0 18px; padding:0;" class="small">${rec.collection_gaps.map(g => `<li><strong class="mono">${esc(g.id)}</strong> (${esc(g.priority)}): ${esc(g.gap)}${g.recommended_pivot ? `<div class="muted">Pivot: ${esc(g.recommended_pivot)}</div>` : ""}</li>`).join("")}</ul>`;
        if (meta.status === "collection-gap") {
          html += `<div class="card-divider"><strong class="small">Open collection gaps (${rec.collection_gaps.length})</strong>${blindGapList}</div>`;
        } else {
          html += `<details class="inline-more" style="margin-top:10px;"><summary>Open collection gaps (${rec.collection_gaps.length})</summary><div class="inline-more-body">${blindGapList}</div></details>`;
        }
      }
      html += `</div>`;

      // Spot-check Evidence
      html += `<div class="card">
        <div class="between" style="margin-bottom:8px;">
          <div>
            <h2 class="step-kicker">2. Spot-Check Evidence</h2>
            <div class="small">${formatSourceSummary(meta, evList.length)}</div>
          </div>
          <span class="pill ${st.verifiedEv.size >= 1 ? "ok" : ""}" id="evCountPill" role="status" aria-live="polite">${st.verifiedEv.size} of ${evList.length} checked</span>
        </div>
        <div class="muted small" style="margin-bottom:10px;">Check off at least one item you inspected (open <em>Saved copy</em> or <em>Source</em> to verify).</div>
        ${renderEvidenceItems(evList, st, true, false, 5, shouldShowEvidenceChecks(meta, st, true, false, isReadOnlyLive()))}
      </div>`;

      // Optional deep-dive drawers grouped cleanly (collapsed by default)
      const blindSubParts = [];
      const qoiArt = sats.find(a => a.technique === "quality-of-info");
      if (qoiArt) {
        const qr = renderSatDrawer(qoiArt, meta, st, true, isStrict, false, validEvIds, false, true);
        if (qr) blindSubParts.push(qr);
      }
      sats.filter(a => a.technique !== "quality-of-info" && a.technique !== "kac").forEach(a => {
        const sr = renderSatDrawer(a, meta, st, true, isStrict, false, validEvIds, false, true);
        if (sr) blindSubParts.push(sr);
      });
      if (blindSubParts.length) {
        html += drawerHtml("drawer-blind-analysis", "Optional deep-dive analysis", `<span class="muted small">${blindSubParts.length} technique${blindSubParts.length === 1 ? "" : "s"}</span>`, blindSubParts.join(""), false);
      }
      const kacArt = sats.find(a => a.technique === "kac");
      if (kacArt && !isStrict) html += renderKacSection(rec, kacArt, meta, st, true, false);
      if (kacArt && isStrict && kacArt._strict_hidden_count) {
        html += `<div class="muted small" style="padding:2px 4px 12px;"><em>${kacArt._strict_hidden_count} key assumption${kacArt._strict_hidden_count === 1 ? "" : "s"} hidden until Step 2.</em></div>`;
      }
      if (rec.links && rec.links.length) {
        const lBody = rec.links.map(lk => `<div class="small" style="margin-bottom:4px;"><span class="muted">${esc(lk.relationship)}</span> &rarr; <strong class="mono">${esc(lk.target_id)}</strong>${lk.note ? ` - <span class="muted">${esc(lk.note)}</span>` : ""}</div>`).join("");
        html += drawerHtml("drawer-links-blind", `Connected records (${rec.links.length})`, "", lBody, false);
      }

      // STEP 3: Independent Call
      const altLen = st.altConsidered.trim().length;
      const optsInfo = getBlindOptions(rec, meta);
      const rateTargetText = st.blindChoiceLabel
        ? `Rating likelihood for: "${st.blindChoiceLabel}"`
        : (optsInfo.options.length ? "Pick an option above so it's clear what you're rating." : "Rate how likely your conclusion above is.");
      const confHints = {
        low: "Low - thin or single-source",
        moderate: "Moderate - credible with gaps",
        high: "High - strong, corroborated"
      };
      html += `<div class="card accent">
        <h2 class="step-kicker">3. Your Independent Call</h2>
        <div style="font-weight:600; margin-top:4px;">${esc(optsInfo.prompt)}</div>`;
      if (optsInfo.options.length) {
        html += `<div class="opt-list" role="radiogroup" aria-label="${esc(optsInfo.prompt)}">` + optsInfo.options.map(opt => {
          const sel = st.blindChoice === opt.id;
          return `<button type="button" role="radio" aria-checked="${sel ? "true" : "false"}" class="opt-card ${sel ? "selected" : ""}" data-action="blind-choice" data-opt="${esc(opt.id)}" data-focus-key="opt-${esc(opt.id)}">
            <span class="opt-dot" aria-hidden="true">${sel ? "\u2713" : ""}</span>
            <span style="min-width:0;">
              <strong style="display:block; font-size:13px;">${esc(opt.title)}</strong>
              ${opt.desc ? `<span class="muted small" style="display:block; margin-top:2px;">${esc(opt.desc)}</span>` : ""}
            </span>
          </button>`;
        }).join("") + `</div>`;
      } else {
        html += `<div class="field" style="margin-top:8px;">
          <label for="blindFreeInput">Independent answer * (min 10 chars)</label>
          <input id="blindFreeInput" type="text" value="${esc(st.blindCall)}" data-input-action="field" data-field="blindCall" placeholder="Write your best answer based on the evidence above" />
        </div>`;
      }

      if (st.blindChoiceSkipLikelihood) {
        html += `<div class="subbox small muted" style="margin-top:12px;">No likelihood or confidence needed when selecting insufficient evidence / halt.</div>`;
      } else {
        html += `<div class="subbox" style="margin-top:12px;">
          <div class="muted small" id="rateTargetCaption" style="margin-bottom:8px;">${esc(rateTargetText)}</div>
          <div class="grid2">
            <div class="field">
              <label for="blindPhiaSel">How likely is your chosen option? *</label>
              <select id="blindPhiaSel" data-change-action="field" data-field="blindPhia">
                <option value="" ${st.blindPhia === "" ? "selected" : ""}>Select likelihood&hellip;</option>
                ${meta.phia_options.map(p => `<option value="${esc(p.id)}" ${st.blindPhia === p.id ? "selected" : ""}>${esc(plainPhia(p.id))}</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label for="blindConfSel">How confident are you in the evidence? *</label>
              <select id="blindConfSel" data-change-action="field" data-field="blindConf">
                <option value="" ${st.blindConf === "" ? "selected" : ""}>Select confidence&hellip;</option>
                ${meta.confidence_options.map(c => `<option value="${esc(c)}" ${st.blindConf === c ? "selected" : ""}>${esc(confHints[c] || c)}</option>`).join("")}
              </select>
            </div>
          </div>
        </div>`;
      }
      if (optsInfo.options.length) {
        html += `<div class="field" style="margin-top:10px;">
          <label for="blindNoteInput">Quick note (optional)</label>
          <input id="blindNoteInput" type="text" value="${esc(st.blindCall)}" data-input-action="field" data-field="blindCall" placeholder="Optional note explaining why you picked that option" />
        </div>`;
      }
      html += `<div class="field" style="margin-top:10px;">
          <div class="between"><label for="blindAltInput">Competing explanation considered (optional)</label><span id="altCounter" class="muted small mono tabular">${altLen} / 300 max${altLen > 0 && altLen < 10 ? " (min 10 or clear)" : ""}</span></div>
          <textarea id="blindAltInput" rows="2" maxlength="300" data-input-action="field" data-field="altConsidered" placeholder="e.g. Could be shared third-party tooling rather than the same actor (or leave blank)">${esc(st.altConsidered)}</textarea>
        </div>
      </div>`;

    } else {
      // TRANSPARENT VIEW (default)
      const j = rec.judgment || {};
      const aiJ = j.ai_judgment || null;
      const effJ = j.effective_judgment || {};
      const cal = j.calibration || {};
      const isGap = meta.status === "collection-gap";
      const qoiArt = sats.find(a => a.technique === "quality-of-info");

      if (st.revealedViaGate && !isConsumer) {
        const cmp = computeBlindAgreement(rec, meta, st);
        const myRating = st.blindChoiceSkipLikelihood
          ? "Insufficient evidence / halt"
          : [st.blindPhia ? plainPhia(st.blindPhia) : "", st.blindConf ? `${st.blindConf[0].toUpperCase() + st.blindConf.slice(1)} confidence` : ""].filter(Boolean).join(" \u00b7 ");
        const aiRating = isGap
          ? "Halted: no likelihood assigned"
          : [cmp.aiPhia ? plainPhia(cmp.aiPhia) : "", cmp.aiConf ? `${cmp.aiConf[0].toUpperCase() + cmp.aiConf.slice(1)} confidence` : ""].filter(Boolean).join(" \u00b7 ");
        html += `<div class="card accent">
          <div class="between" style="margin-bottom:8px;">
            <div class="row" style="gap:8px;">
              <h2 class="step-kicker" style="margin:0;">Blind Review Result</h2>
              <span class="pill ${cmp.tone}">${esc(cmp.badge)}</span>
              <span class="pill">${st.blindMode === "light" ? "Light Blind" : "Strict Blind"}</span>
            </div>
            <button type="button" class="ghost small" data-action="start-blind">Re-open blind view</button>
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
              <div style="color:var(--primary-text); font-weight:600; margin-bottom:3px;">AI draft conclusion</div>
              ${cmp.aiSummaryLabel ? `<div style="font-weight:600;">${esc(cmp.aiSummaryLabel)}</div>` : ""}
              <div class="muted">${esc(aiRating)}</div>
            </div>
          </div>
          <div class="row" style="gap:8px;">
            ${!isGap ? `<button type="button" class="primary small" data-action="open-weigh-in" data-dec="endorse">Agree with AI &rarr; Endorse</button>` : ""}
            <button type="button" class="secondary small" data-action="open-weigh-in" data-dec="amend" data-prefill="1">Keep my call / adjust &rarr; Amend</button>
            <button type="button" class="secondary small" data-action="open-weigh-in" data-dec="defer">Park &rarr; Defer</button>
          </div>
        </div>`;
      }

      // Verdict Hero Card
      const tryBlindChip = (!isConsumer && !meta.is_terminal && GATE_STATUSES.has(meta.status) && !st.revealedViaGate && (canUseView("strict-blind") || canUseView("light-blind")))
        ? `<button type="button" class="secondary small no-print" data-action="start-blind">Try Blind Review</button>` : "";
      const heroRiskPills = [];
      if (rec.collection_gaps && rec.collection_gaps.length) {
        heroRiskPills.push(`<span class="pill err">${rec.collection_gaps.length} open gap${rec.collection_gaps.length === 1 ? "" : "s"}</span>`);
      }
      if (qoiArt && qoiArt.overall_quality === "low") {
        heroRiskPills.push(`<span class="pill warn">Low source quality</span>`);
      }
      if (meta.unique_source_count <= 1 && !INACTIVE_STATUSES.has(meta.status)) {
        heroRiskPills.push(`<span class="pill warn">1 source</span>`);
      }
      const scopeBits = [
        claim.scope || "",
        claim.timeframe || "",
        (dc.consumers && dc.consumers.length) ? `For: ${dc.consumers.join(", ")}` : "",
        (dc.requirement_ids && dc.requirement_ids.length) ? `PIRs: ${dc.requirement_ids.join(", ")}` : ""
      ].filter(Boolean);
      html += `<div class="card">
        <div class="between" style="margin-bottom:8px;">
          <h2 class="step-kicker" style="margin:0;">${isConsumer ? "Bottom Line" : "AI Verdict"}</h2>
          ${tryBlindChip}
        </div>
        ${cal.outcome ? `<div class="subbox small" style="margin:0 0 10px; border-color:var(--primary);"><strong>Real-world outcome:</strong> <span class="mono">${esc(cal.outcome)}</span> ${cal.resolution_note ? `- ${esc(cal.resolution_note)}` : ""}</div>` : ""}
        <h1 class="question-title">${esc(claim.question || claim.title || meta.assessment_id)}</h1>
        <blockquote class="claim">${esc(claim.statement || "")}</blockquote>
        <div class="row" style="gap:8px; margin-top:8px;">
          <span class="small"><strong>${esc(plainPhia(effJ.estimative_probability))}</strong> <span class="muted">&middot; ${esc(plainConf(effJ.analytic_confidence))}</span></span>
          ${heroRiskPills.join("")}
        </div>`;

      const act = resolveDecisionActions(dc, isGap, effJ.estimative_probability, cal.outcome);
      if (act.primaryActText || act.extraRows.length) {
        html += `<div class="card-divider">`;
        if (act.primaryActText) {
          html += `<div class="small muted" style="font-weight:600; margin-bottom:2px;">${esc(act.primaryActLabel)}</div><div>${esc(act.primaryActText)}</div>`;
        }
        if (act.extraRows.length) {
          const extraHtml = act.extraRows.map((r, i) => `<div${i > 0 ? ' style="margin-top:4px;"' : ""}><strong>${esc(r.label)}:</strong> ${esc(r.text)}</div>`).join("");
          html += `<details class="inline-more"><summary>${esc(act.secondarySummary)}</summary><div class="inline-more-body small muted">${extraHtml}</div></details>`;
        }
        html += `</div>`;
      }
      if (scopeBits.length) {
        html += `<div class="muted small" style="margin-top:10px;">${esc(scopeBits.join(" \u00b7 "))}</div>`;
      }
      html += `</div>`;

      // Rationale Card (narrative only + override note if amended)
      html += `<div class="card">
        <h2 class="step-kicker" style="margin-bottom:6px;">${isConsumer ? "Assessment Summary" : "Reasoning"}</h2>
        <p style="margin:0;">${formatNarrativeWithCitations(claim.narrative || "", validEvIds)}</p>`;
      if (!isConsumer && aiJ && (effJ.estimative_probability !== aiJ.estimative_probability || effJ.analytic_confidence !== aiJ.analytic_confidence)) {
        html += `<div class="card-divider small muted">
          <strong>Human override:</strong> AI said ${esc(plainPhia(aiJ.estimative_probability))} (${esc(aiJ.analytic_confidence || "-")}); current call is ${esc(plainPhia(effJ.estimative_probability))} (${esc(effJ.analytic_confidence || "-")}).
        </div>`;
      }
      html += `</div>`;

      // 1. Evidence & sources (collapsed by default; clicking [E#] opens and scrolls to item)
      const showEvChecks = shouldShowEvidenceChecks(meta, st, false, isConsumer, isReadOnlyLive());
      const evDrawerHelper = showEvChecks
        ? `<div class="muted small" style="margin-bottom:8px;">Tick sources you spot-checked to record them in this Endorse/Amend review.</div>`
        : "";
      html += drawerHtml(
        "drawer-evidence",
        `Evidence & sources (${evList.length})`,
        `<span id="evDrawerMeta" class="muted small">${esc(formatEvidenceDrawerMeta(evList, meta, st, isConsumer, showEvChecks))}</span>`,
        `<div class="muted small" style="margin-bottom:${showEvChecks ? "4px" : "8px"};">${formatSourceSummary(meta, evList.length)}</div>` + evDrawerHelper + renderEvidenceItems(evList, st, false, isConsumer, 0, showEvChecks),
        false
      );

      // 2. Key Assumptions (collapsed by default)
      const kacArt = sats.find(a => a.technique === "kac");
      if (kacArt && !isConsumer) html += renderKacSection(rec, kacArt, meta, st, false, false);

      // 3. Missing evidence / collection gaps (open by default ONLY when status === collection-gap)
      if (rec.collection_gaps && rec.collection_gaps.length) {
        const gapsBody = `<ul style="margin:0 0 0 18px; padding:0;" class="small">${rec.collection_gaps.map(g =>
          `<li style="margin-bottom:6px;"><strong class="mono">${esc(g.id)}</strong> <span class="muted">(${esc(g.priority)})</span>: ${esc(g.gap)}${g.recommended_pivot ? `<div class="muted">Pivot: ${esc(g.recommended_pivot)}</div>` : ""}${!isConsumer && g.resolves && g.resolves.length ? `<div class="muted mono">Resolves: ${esc(g.resolves.join(", "))}</div>` : ""}</li>`
        ).join("")}</ul>`;
        html += drawerHtml(
          "drawer-gaps",
          `Missing evidence (${rec.collection_gaps.length} gap${rec.collection_gaps.length === 1 ? "" : "s"})`,
          isGap ? `<span class="pill err">Halted</span>` : `<span class="muted small">${rec.collection_gaps.filter(g => g.priority === "high").length ? `${rec.collection_gaps.filter(g => g.priority === "high").length} high` : "open"}</span>`,
          gapsBody,
          isGap
        );
      }

      // 4. Consolidated Structured Analysis drawer (groups all non-KAC SATs)
      const satOrder = sats.filter(a => a.technique !== "kac");
      const satParts = [];
      const satLabels = [];
      const satShortName = {
        "quality-of-info": "Source quality",
        "ach": "ACH",
        "cluster-diamond": "Diamond",
        "chronology": "Timeline",
        "deception-check": "Deception",
        "scenario-foresight": "Scenarios",
        "devils-advocacy": "Counter-argument",
        "indicators-signposts": "Signposts"
      };
      satOrder.forEach(a => {
        const rendered = renderSatDrawer(a, meta, st, false, false, isConsumer, validEvIds, false, true);
        if (rendered) {
          satParts.push(rendered);
          satLabels.push(satShortName[a.technique] || a.technique);
        }
      });
      if (satParts.length) {
        const achOvCount = Object.keys(st.cellOverrides).length;
        const analysisRight = (achOvCount ? `<span class="pill pri">${achOvCount} override${achOvCount === 1 ? "" : "s"}</span> ` : "") +
          `<span class="muted small">${esc(satLabels.join(" \u00b7 "))}</span>`;
        html += drawerHtml(
          "drawer-analysis",
          "Structured analysis",
          analysisRight,
          satParts.join(""),
          achOvCount > 0
        );
      }

      // 5. Consolidated Audit, Provenance & Lifecycle drawer (hidden in strict blind and consumer views)
      if (!isStrict && !isConsumer) {
        html += renderProvenanceDrawer(rec, meta, st, isBlind, isStrict, isConsumer);
      }

      // On-demand Weigh-In Card
      if (!isConsumer && !meta.is_terminal && st.weighInOpen) {
        const cliCmd = buildCliCommand(meta, st);
        const ovCount = Object.keys(st.cellOverrides).length + Object.keys(st.kacOverrides).length;
        const needAltStrict = isStrictProfile(meta);
        const roLive = isReadOnlyLive();
        html += `<div class="card accent" id="weighInCard">
          <div class="between">
            <h2 class="step-kicker" style="margin:0;">Weigh In on ${esc(meta.assessment_id)}</h2>
            <button type="button" class="ghost small" data-action="close-weigh-in">Collapse</button>
          </div>
          ${roLive ? `<div class="warnbox" style="margin-top:8px;">${esc(readOnlyFooterCopy())} Controls below are disabled in read-only mode.</div>` : ""}
          ${st.conflict409 ? `<div class="errbox" role="alert"><strong>Version conflict (409):</strong> Another edit updated this assessment on disk. Your draft inputs are preserved.<div style="margin-top:8px;"><button type="button" class="secondary small" data-action="reload-keep-draft">Reload latest &amp; keep my draft</button></div></div>` : ""}
          <div class="disp-group" role="group" aria-label="Review disposition">
            ${["endorse", "amend", "defer", "reject", "retract"].map(d => {
              const dis = (d === "endorse" && isGap) || roLive;
              return `<button type="button" class="disp-btn ${st.decision === d ? "active" : ""}" aria-pressed="${st.decision === d ? "true" : "false"}" ${dis ? "disabled" : ""} title="${esc(DISP_TITLE[d] || d)}${d === "endorse" && isGap ? " (cannot endorse collection-gap directly)" : ""}" data-action="set-dec" data-dec="${d}" data-focus-key="disp-${d}">${esc(DISP_LABEL[d] || d)}</button>`;
            }).join("")}
          </div>
          ${isGap ? `<div class="muted small" style="margin-bottom:10px;">Paused for missing evidence. Use <strong>Park (Defer)</strong> to keep it open, or <strong>Adjust (Amend)</strong> (requires likelihood &amp; confidence below).</div>` : ""}
          ${st.decision === "retract" && confirmRetractKey === meta.key ? `<div class="errbox" role="alert"><strong>Confirm permanent retraction:</strong> Retracting marks ${esc(meta.assessment_id)} terminal and removes it from active reliance. Click <em>Save (Retract)</em> again to confirm, or switch disposition.</div>` : ""}

          ${st.decision === "amend" ? `<div class="subbox" style="margin-bottom:12px;">
            <div class="small" style="font-weight:600; margin-bottom:8px;">Updated values${ovCount ? ` \u00b7 <span style="color:var(--primary-text);">${ovCount} matrix/assumption override${ovCount === 1 ? "" : "s"} staged</span>` : ""}</div>
            <div class="grid2">
              <div class="field"><label for="amendPhiaSel">Updated likelihood${isGap ? " *" : ""}</label><select id="amendPhiaSel" ${roLive ? "disabled" : ""} data-change-action="field" data-field="amendPhia">
                <option value="">${isGap ? "(required to exit gap)" : "(keep current)"}</option>
                ${meta.phia_options.map(p => `<option value="${esc(p.id)}" ${st.amendPhia === p.id ? "selected" : ""}>${esc(plainPhia(p.id))}</option>`).join("")}
              </select></div>
              <div class="field"><label for="amendConfSel">Updated confidence${isGap ? " *" : ""}</label><select id="amendConfSel" ${roLive ? "disabled" : ""} data-change-action="field" data-field="amendConf">
                <option value="">${isGap ? "(required to exit gap)" : "(keep current)"}</option>
                ${meta.confidence_options.map(c => `<option value="${esc(c)}" ${st.amendConf === c ? "selected" : ""}>${esc(c[0].toUpperCase() + c.slice(1))}</option>`).join("")}
              </select></div>
            </div>
            <div class="field" style="margin-top:8px;"><label for="amendStmtInput">Updated claim statement (optional)</label><input id="amendStmtInput" type="text" ${roLive ? "disabled" : ""} value="${esc(st.amendClaimStmt)}" data-input-action="field" data-field="amendClaimStmt" placeholder="(keep current)" /></div>
          </div>` : ""}

          ${(!roLive && (st.decision === "endorse" || st.decision === "amend")) ? (() => {
            const pivotalSet = new Set();
            sats.forEach(a => {
              if (a.technique === "ach" && a.sensitivity && Array.isArray(a.sensitivity.pivotal_evidence_refs)) {
                a.sensitivity.pivotal_evidence_refs.forEach(r => pivotalSet.add(r));
              }
            });
            const kacAssumps = kacArt ? (kacArt.assumptions || []) : [];
            const upstreamAssumps = (rec.links || []).filter(lk => lk && lk.target_type === "assumption" && lk.target_id);
            const highKacs = kacAssumps.filter(a => a.fragility === "high");
            const strictHighReq = st.decision === "endorse" && isStrictProfile(meta) && highKacs.length > 0;
            const highDone = highKacs.filter(a => st.reviewedKac.has(a.id)).length;
            const totalKac = kacAssumps.length + upstreamAssumps.length;
            const checkedKac = kacAssumps.filter(a => st.reviewedKac.has(a.id)).length +
              upstreamAssumps.filter(u => st.reviewedKac.has(u.target_id)).length;
            const evChips = evList.map(ev => {
              const checked = st.verifiedEv.has(ev.id);
              const isPiv = pivotalSet.has(ev.id);
              const tipBits = [
                ev.source_group || "",
                ev.summary ? trunc(ev.summary, 140) : "",
                isPiv ? "(ACH pivotal)" : "",
                ev.verified_by_human ? "(previously verified)" : ""
              ].filter(Boolean);
              return `<button type="button" class="vpick-chip mono ${checked ? "checked" : ""}" aria-pressed="${checked ? "true" : "false"}" data-action="toggle-ev-chip" data-ev="${esc(ev.id)}" data-pivotal="${isPiv ? "1" : "0"}" title="${esc(tipBits.join(" - "))}">${checked ? "\u2713 " : ""}${esc(ev.id)}${isPiv ? " \u2605" : ""}</button>`;
            }).join("");
            let kacPickerHtml = "";
            if (totalKac > 0) {
              const kacPillCls = strictHighReq ? (highDone === highKacs.length ? "ok" : "warn") : (checkedKac > 0 ? "ok" : "");
              const kacPillTxt = strictHighReq ? `${highDone}/${highKacs.length} high-risk` : `${checkedKac}/${totalKac}`;
              const kacChips = kacAssumps.map(a => {
                const isHigh = a.fragility === "high";
                const checked = st.reviewedKac.has(a.id);
                const chipLabel = isHigh ? `${a.id} high` : a.id;
                const tipBits = [a.fragility ? `${a.fragility} risk` : "", a.statement ? trunc(a.statement, 160) : ""].filter(Boolean);
                return `<button type="button" class="vpick-chip mono ${checked ? "checked" : ""} ${isHigh ? "warn-req" : ""}" aria-pressed="${checked ? "true" : "false"}" data-action="toggle-kac-chip" data-kac="${esc(a.id)}" data-kac-label="${esc(chipLabel)}" title="${esc(tipBits.join(" - "))}">${checked ? "\u2713 " : ""}${esc(chipLabel)}</button>`;
              }).join("") + upstreamAssumps.map(u => {
                const checked = st.reviewedKac.has(u.target_id);
                const tipBits = [u.relationship || "", u.note ? trunc(u.note, 140) : ""].filter(Boolean);
                return `<button type="button" class="vpick-chip mono ${checked ? "checked" : ""}" aria-pressed="${checked ? "true" : "false"}" data-action="toggle-kac-chip" data-kac="${esc(u.target_id)}" data-kac-label="${esc(u.target_id)}" title="${esc(tipBits.join(" - "))}">${checked ? "\u2713 " : ""}${esc(u.target_id)}</button>`;
              }).join("");
              kacPickerHtml = `<div id="weighInVerifyKac" style="margin-top:10px; padding-top:10px; border-top:1px solid var(--border);">
                <div class="between" style="gap:6px;">
                  <div class="row" style="gap:6px;">
                    <span class="field-label">Key assumptions reviewed${strictHighReq ? " * (all high-risk required)" : " (optional)"}</span>
                    <span id="weighInKacCount" class="pill ${kacPillCls}" style="font-size:11.5px;">${esc(kacPillTxt)}</span>
                  </div>
                  <button type="button" class="ghost small" style="padding:2px 6px; color:var(--primary-text);" data-action="open-drawer-jump" data-drawer="drawer-kac">Open assumptions &uarr;</button>
                </div>
                <div class="vpick-list">${kacChips}</div>
              </div>`;
            }
            return `<div class="subbox" style="margin-bottom:12px;">
              <div id="weighInVerifyEv">
                <div class="between" style="gap:6px;">
                  <div class="row" style="gap:6px;">
                    <span class="field-label">Sources checked * (at least 1)</span>
                    <span id="weighInEvCount" class="pill ${st.verifiedEv.size >= 1 ? "ok" : ""}" style="font-size:11.5px;">${st.verifiedEv.size}/${evList.length}</span>
                  </div>
                  <div class="row" style="gap:4px;">
                    <button type="button" id="btnClearEvChecks" class="ghost small ${st.verifiedEv.size > 0 ? "" : "hidden"}" style="padding:2px 6px;" data-action="clear-ev-checks">Clear</button>
                    <button type="button" class="ghost small" style="padding:2px 6px; color:var(--primary-text);" data-action="open-drawer-jump" data-drawer="drawer-evidence">Open full list &uarr;</button>
                  </div>
                </div>
                <div class="vpick-list">${evChips}</div>
                ${pivotalSet.size > 0 ? `<div class="muted small" style="margin-top:6px;">\u2605 = pivotal source (decisive in ACH; removing it flips or ties the top hypothesis; recommended to check)</div>` : ""}
              </div>
              ${kacPickerHtml}
              <div class="muted small" style="margin-top:8px;">Selections stay synced with the Evidence and Key assumptions drawers and are saved to this review's audit trail.</div>
            </div>`;
          })() : ""}

          <div class="grid2">
            <div class="field"><label for="revIdInput">Reviewer ID</label><input id="revIdInput" type="text" class="mono" ${roLive ? "disabled" : ""} value="${esc(st.reviewer)}" data-input-action="field" data-field="reviewer" /></div>
            ${(st.decision === "endorse" || st.decision === "amend") ? (() => {
              const revAltLen = st.altConsidered.trim().length;
              return `<div class="field"><label for="revAltInput">Competing explanation considered (optional)</label><input id="revAltInput" type="text" maxlength="300" ${roLive ? "disabled" : ""} value="${esc(st.altConsidered)}" data-input-action="field" data-field="altConsidered" placeholder="e.g. Shared third-party tooling rather than same actor (leave blank to skip)" /><div id="revAltHint" class="muted small ${revAltLen > 0 && revAltLen < 10 ? "" : "hidden"}">Needs at least 10 chars or leave blank.</div></div>`;
            })() : ""}
          </div>
          ${(() => {
            const rp = RATIONALE_PROMPT[st.decision] || RATIONALE_PROMPT.endorse;
            return `<div class="field" style="margin-top:10px;">
              <label for="revRatInput">${esc(rp.label)}</label>
              <textarea id="revRatInput" rows="2" ${roLive ? "disabled" : ""} data-input-action="field" data-field="rationale" placeholder="${esc(rp.placeholder)}">${esc(st.rationale)}</textarea>
              <div class="muted small">${esc(rp.hint)}</div>
            </div>`;
          })()}
          ${st.feedback ? `<div class="${st.feedback.kind === "err" ? "errbox" : "warnbox"}" role="${st.feedback.kind === "err" ? "alert" : "status"}">${esc(st.feedback.text)}</div>` : ""}
        </div>`;

        const curClr = meta.dissemination_clearance || "unset";
        const advBody = `
          <div class="grid2" style="margin-bottom:12px;">
            <div class="field"><label for="advClrSel">Dissemination clearance (current: ${esc(curClr)})</label><select id="advClrSel" ${roLive ? "disabled" : ""} data-change-action="field" data-field="clearance">
              <option value="" ${st.clearance === "" ? "selected" : ""}>(keep ${esc(curClr)})</option>
              ${meta.clearance_options.map(c => `<option value="${esc(c)}" ${st.clearance === c ? "selected" : ""}>${esc(c)}</option>`).join("")}
            </select></div>
            <div class="field"><span class="field-label">CLI shell quoting</span>
              <div class="row" style="gap:6px;">
                <button type="button" class="${shellKind === "powershell" ? "primary" : "secondary"} small" data-action="set-shell" data-shell="powershell">PowerShell</button>
                <button type="button" class="${shellKind === "posix" ? "primary" : "secondary"} small" data-action="set-shell" data-shell="posix">POSIX</button>
              </div>
            </div>
          </div>
          <div class="subbox">
            <div class="between" style="margin-bottom:6px;"><span class="muted small mono">Equivalent CLI command (${shellKind === "powershell" ? "PowerShell" : "POSIX"})</span><button type="button" class="secondary small" data-action="copy-cli">Copy CLI</button></div>
            <pre id="cliPreview" class="codebox mono">${esc(cliCmd)}</pre>
          </div>`;
        html += drawerHtml("drawer-advanced", "Advanced: Clearance & CLI command", "", advBody, BOOT.mode === "static");
      }
    }

    root.innerHTML = html;
    updateStickyBar();
  }

  async function startBlindReview() {
    if (!activePayload) return;
    if (!canUseView("strict-blind") && !canUseView("light-blind")) {
      toast("Blind views are not bundled in this export.", true);
      return;
    }
    const meta = activePayload.meta;
    const st = getState(meta);
    if (currentTab !== "workbench") switchTab("workbench");
    let bm = meta.default_blind_view || "strict-blind";
    if (!canUseView(bm)) bm = canUseView("strict-blind") ? "strict-blind" : "light-blind";
    st.stage = 1;
    st.revealedViaGate = false;
    st.view = bm;
    st.unanchored = true;
    st.sawLightBlind = (bm === "light-blind");
    st.blindMode = bm === "light-blind" ? "light" : "strict";
    st.lastBlindMode = st.blindMode;
    st.weighInOpen = false;
    // Auto-collapse queue rail to prevent side-channel anchoring during blind review.
    queueOpen = false;
    updateHeader();
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
  }

  function restoreFocusByKey(key) {
    if (!key) return;
    const el = document.querySelector(`[data-focus-key="${CSS && CSS.escape ? CSS.escape(key) : key.replace(/"/g, "")}"]`);
    if (el && typeof el.focus === "function") {
      try { el.focus(); } catch (_) {}
    }
  }

  function openWeighIn(decision, prefillFromBlind) {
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
      if (card) card.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
    }, 30);
  }

  function selectBlindChoice(optId) {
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
    window.scrollTo({ top: y, behavior: "auto" });
    restoreFocusByKey(`opt-${optId}`);
  }

  function updateCliPreviewIfOpen(meta, st) {
    const cli = document.getElementById("cliPreview");
    if (cli) cli.textContent = buildCliCommand(meta, st);
  }

  function toggleEv(evId, checkboxEl) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const rec = activePayload.record;
    const st = getState(meta);
    const checked = checkboxEl ? Boolean(checkboxEl.checked) : !st.verifiedEv.has(evId);
    if (checked) st.verifiedEv.add(evId); else st.verifiedEv.delete(evId);
    const chkEl = document.getElementById(`ev-chk-${evId}`);
    if (chkEl && chkEl !== checkboxEl) chkEl.checked = checked;
    const itemEl = document.getElementById(`ev-item-${evId}`);
    if (itemEl) itemEl.classList.toggle("checked", checked);
    document.querySelectorAll('[data-action="toggle-ev-chip"]').forEach(btn => {
      if (btn.dataset.ev !== evId) return;
      btn.classList.toggle("checked", checked);
      btn.setAttribute("aria-pressed", checked ? "true" : "false");
      const piv = btn.dataset.pivotal === "1" ? " \u2605" : "";
      btn.textContent = `${checked ? "\u2713 " : ""}${evId}${piv}`;
    });
    const evList = rec.evidence || [];
    const pill = document.getElementById("evCountPill");
    if (pill) {
      pill.textContent = `${st.verifiedEv.size} of ${evList.length} checked`;
      pill.className = `pill ${st.verifiedEv.size >= 1 ? "ok" : ""}`;
    }
    const evDrawerMeta = document.getElementById("evDrawerMeta");
    if (evDrawerMeta) {
      const isConsumer = st.view === "consumer";
      const showEvChecks = shouldShowEvidenceChecks(meta, st, st.stage === 1, isConsumer, isReadOnlyLive());
      evDrawerMeta.textContent = formatEvidenceDrawerMeta(evList, meta, st, isConsumer, showEvChecks);
    }
    const wiEvCount = document.getElementById("weighInEvCount");
    if (wiEvCount) {
      wiEvCount.textContent = `${st.verifiedEv.size}/${evList.length}`;
      wiEvCount.className = `pill ${st.verifiedEv.size >= 1 ? "ok" : ""}`;
    }
    const clrBtn = document.getElementById("btnClearEvChecks");
    if (clrBtn) clrBtn.classList.toggle("hidden", st.verifiedEv.size === 0);
    updateCliPreviewIfOpen(meta, st);
    updateStickyBar();
  }

  function toggleKac(kacId, checkboxEl) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const rec = activePayload.record;
    const st = getState(meta);
    const checked = checkboxEl ? Boolean(checkboxEl.checked) : !st.reviewedKac.has(kacId);
    if (checked) st.reviewedKac.add(kacId); else st.reviewedKac.delete(kacId);
    document.querySelectorAll("[data-kac-chk]").forEach(inp => {
      if (inp.dataset.kacChk !== kacId) return;
      if (inp !== checkboxEl) inp.checked = checked;
      const rowEl = inp.closest(".ev-item");
      if (rowEl) {
        rowEl.classList.toggle("checked", checked);
        if (inp.dataset.highRisk === "1") {
          rowEl.style.borderColor = checked ? "" : "var(--warning)";
        }
      }
    });
    document.querySelectorAll('[data-action="toggle-kac-chip"]').forEach(btn => {
      if (btn.dataset.kac !== kacId) return;
      btn.classList.toggle("checked", checked);
      btn.setAttribute("aria-pressed", checked ? "true" : "false");
      const lbl = btn.dataset.kacLabel || kacId;
      btn.textContent = `${checked ? "\u2713 " : ""}${lbl}`;
    });
    const kacArt = (rec.sat_artifacts || []).find(a => a.technique === "kac");
    const assumps = kacArt ? (kacArt.assumptions || []) : [];
    const upstreamAssumps = (rec.links || []).filter(lk => lk && lk.target_type === "assumption" && lk.target_id);
    const kacDrawerMeta = document.getElementById("kacDrawerMeta");
    if (kacDrawerMeta) {
      const isBlind = st.view === "strict-blind" || st.view === "light-blind";
      const isStrict = st.view === "strict-blind";
      const showKacChecks = shouldShowKacChecks(meta, st, isBlind, isStrict, st.view === "consumer", isReadOnlyLive());
      kacDrawerMeta.innerHTML = formatKacDrawerMeta(assumps, upstreamAssumps, st, showKacChecks);
    }
    const wiKacCount = document.getElementById("weighInKacCount");
    if (wiKacCount) {
      const highKacs = assumps.filter(a => a.fragility === "high");
      const strictHighReq = st.decision === "endorse" && isStrictProfile(meta) && highKacs.length > 0;
      const highDone = highKacs.filter(a => st.reviewedKac.has(a.id)).length;
      const totalKac = assumps.length + upstreamAssumps.length;
      const checkedKac = assumps.filter(a => st.reviewedKac.has(a.id)).length +
        upstreamAssumps.filter(u => st.reviewedKac.has(u.target_id)).length;
      wiKacCount.textContent = strictHighReq ? `${highDone}/${highKacs.length} high-risk` : `${checkedKac}/${totalKac}`;
      wiKacCount.className = `pill ${strictHighReq ? (highDone === highKacs.length ? "ok" : "warn") : (checkedKac > 0 ? "ok" : "")}`;
    }
    updateCliPreviewIfOpen(meta, st);
    updateStickyBar();
  }

  function setFieldLive(field, val) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st[field] = val;
    if (field === "reviewer") persistReviewer(val);
    if (field === "altConsidered") {
      const len = val.trim().length;
      const ctr = document.getElementById("altCounter");
      if (ctr) ctr.textContent = `${len} / 300 max${len > 0 && len < 10 ? " (min 10 or clear)" : ""}`;
      const revAltHint = document.getElementById("revAltHint");
      if (revAltHint) revAltHint.classList.toggle("hidden", !(len > 0 && len < 10));
    }
    updateCliPreviewIfOpen(meta, st);
    updateStickyBar();
  }

  async function setAchOverride(ck, baseVal, newVal, focusKey) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const key = meta.key;
    const st = getState(meta);
    if (newVal === baseVal) delete st.cellOverrides[ck];
    else {
      st.cellOverrides[ck] = newVal;
      if (st.decision !== "amend") { st.decision = "amend"; st.autoSwitchedAmend = true; }
    }
    if (!Object.keys(st.cellOverrides).length && !Object.keys(st.kacOverrides).length && st.autoSwitchedAmend) {
      st.decision = meta.status === "collection-gap" ? "defer" : "endorse";
      st.autoSwitchedAmend = false;
    }
    const specs = Object.entries(st.cellOverrides).map(([k, v]) => `${k}=${v}`);
    const myAchSeq = ++achReqSeq;
    if (BOOT.mode === "live" && specs.length) {
      const res = await apiPost("/api/ach/preview", { assessment_id: meta.assessment_id, version: meta.version, overrides: specs });
      if (myAchSeq !== achReqSeq || activeKey !== key) return;
      if (!res.ok) {
        toast(res.data.error || "ACH preview failed.", true);
      } else if (res.data) {
        if (res.data.errors && res.data.errors.length) {
          toast(`ACH preview note: ${res.data.errors.join("; ")}`, true);
        }
        st.achPreview = {
          totals: res.data.scores,
          margin: res.data.sensitivity.score_margin,
          closeCall: res.data.sensitivity.close_call,
          tied: res.data.sensitivity.tied_leading_hypothesis_ids || (res.data.leading_hypothesis_id ? [res.data.leading_hypothesis_id] : []),
          leading: res.data.leading_hypothesis_id,
          sensitivity: res.data.sensitivity
        };
      }
    } else if (!specs.length) {
      st.achPreview = null;
    }
    if (myAchSeq !== achReqSeq || activeKey !== key) return;
    const y = window.scrollY;
    const activeFk = document.activeElement && document.activeElement.getAttribute ? document.activeElement.getAttribute("data-focus-key") : null;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "auto" });
    restoreFocusByKey(activeFk || focusKey);
  }

  function resetAchOverrides() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st.cellOverrides = {};
    st.achPreview = null;
    if (!Object.keys(st.kacOverrides).length && st.autoSwitchedAmend) {
      st.decision = meta.status === "collection-gap" ? "defer" : "endorse";
      st.autoSwitchedAmend = false;
    }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "auto" });
  }

  function setKacOverride(id, baseVal, newVal, focusKey) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    if (newVal === baseVal) delete st.kacOverrides[id];
    else {
      st.kacOverrides[id] = newVal;
      if (st.decision !== "amend") { st.decision = "amend"; st.autoSwitchedAmend = true; }
    }
    if (!Object.keys(st.cellOverrides).length && !Object.keys(st.kacOverrides).length && st.autoSwitchedAmend) {
      st.decision = meta.status === "collection-gap" ? "defer" : "endorse";
      st.autoSwitchedAmend = false;
    }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "auto" });
    restoreFocusByKey(focusKey);
  }

  function resetKacOverrides() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st.kacOverrides = {};
    if (!Object.keys(st.cellOverrides).length && st.autoSwitchedAmend) {
      st.decision = meta.status === "collection-gap" ? "defer" : "endorse";
      st.autoSwitchedAmend = false;
    }
    const y = window.scrollY;
    renderWorkbench();
    window.scrollTo({ top: y, behavior: "auto" });
  }

  async function skipBlindGate() {
    if (!activePayload) return;
    if (currentTab !== "workbench") switchTab("workbench");
    const meta = activePayload.meta;
    const st = getState(meta);
    st.stage = 2;
    st.revealedViaGate = false;
    st.unanchored = false;
    st.blindMode = "none";
    st.view = canUseView("full") ? "full" : allowedViewsList()[0];
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
    toast("Skipped blind review; recorded as anchored review.");
  }

  async function completeStage1() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    if (!canUseView("full")) {
      toast("Full audit view is not bundled in this blind-only export.", true);
      return;
    }
    st.stage = 2;
    st.revealedViaGate = true;
    st.lastBlindMode = st.blindMode;
    st.view = "full";
    st.openDrawers.delete("drawer-evidence");
    await loadAssessment(meta.assessment_id, meta.version, false);
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
  }

  function copyCli() {
    if (!activePayload) return;
    copyStr(buildCliCommand(activePayload.meta, getState(activePayload.meta)), "Copied equivalent CLI command.");
  }

  function showMarkdownModal() {
    if (!activePayload) return;
    openModal(
      `${activePayload.meta.assessment_id} - Markdown source`,
      activePayload.markdown || "",
      [{ text: activePayload.meta.view, cls: "pri" }],
      null,
      activePayload.markdown || ""
    );
  }

  async function openSnapshot(evId, allowUnverified) {
    if (!activePayload) return;
    const meta = activePayload.meta;
    try {
      let snap;
      if (BOOT.mode === "static") {
        const entry = STATIC_BUNDLE && STATIC_BUNDLE.records && STATIC_BUNDLE.records[meta.key];
        snap = entry && entry.snapshots && entry.snapshots[evId];
        if (!snap) throw new Error("Saved copy not bundled in this offline snapshot.");
      } else {
        const q = allowUnverified ? "&allow_unverified=true" : "";
        const url = `/api/assessments/${encodeURIComponent(meta.assessment_id)}/snapshot/${encodeURIComponent(evId)}?version=${meta.version}${q}`;
        const res = await fetch(url, { credentials: "same-origin" });
        const data = await res.json().catch(() => ({ error: "Invalid JSON response" }));
        if (!res.ok && res.status !== 409) throw new Error(data.error || `HTTP ${res.status}`);
        snap = data;
      }
      const badges = [{ text: "Untrusted inert evidence", cls: "" }];
      if (snap.verified) badges.push({ text: "Integrity verified (SHA-256)", cls: "ok" });
      else if (snap.snapshot_ref) badges.push({ text: "Unverified / mismatch", cls: "err" });
      const parts = [];
      if (snap.snapshot_ref) parts.push(`File: ${snap.snapshot_ref}`);
      if (snap.content_hash) parts.push(`Hash: ${snap.content_hash}`);
      if (snap.truncated) parts.push(`[Truncated - total ${snap.total_bytes} bytes]`);
      if (snap.requires_override) {
        parts.push("", "Snapshot content withheld because SHA-256 verification failed.");
      } else if (snap.content) {
        parts.push("", snap.content);
      } else if (snap.missing) {
        parts.push("", "(Saved copy file is missing on disk.)");
      }
      if (snap.workpaper_ref && !snap.requires_override) {
        parts.push("", `--- Workpaper: ${snap.workpaper_ref} ---`, snap.workpaper_content || "(missing)");
      }
      const warnParts = [snap.untrusted_notice, snap.hash_error].filter(Boolean).join("\n\n");
      const extraAct = (BOOT.mode === "live" && snap.requires_override)
        ? { label: "Load unverified anyway", onClick: () => openSnapshot(evId, true) }
        : null;
      openModal(`${meta.assessment_id} \u00b7 ${evId}`, parts.join("\n"), badges, warnParts || null, snap.requires_override ? null : (snap.content || ""), extraAct);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function downloadStix() {
    if (!activePayload) return;
    window.location.href = `/api/assessments/${encodeURIComponent(activePayload.meta.assessment_id)}/stix?version=${activePayload.meta.version}`;
  }

  function buildStaticReviewPatch(meta, st) {
    return {
      schema_hint: "ashlar-review-patch-v1",
      note: "Apply via the equivalent CLI command to validate, chain audit_hash, and save.",
      assessment_id: meta.assessment_id,
      version: meta.version,
      decision: st.decision,
      reviewer: st.reviewer || "analyst:you",
      rationale: st.rationale || blindCallSummaryText(st) || "",
      verified_evidence_refs: Array.from(st.verifiedEv),
      reviewed_assumption_ids: Array.from(st.reviewedKac),
      alternative_considered: st.altConsidered || null,
      unanchored: Boolean(st.unanchored),
      blind_mode: st.blindMode,
      phia: st.decision === "amend" ? (st.amendPhia || null) : null,
      confidence: st.decision === "amend" ? (st.amendConf || null) : null,
      claim_statement: st.decision === "amend" ? (st.amendClaimStmt || null) : null,
      clearance: st.clearance || null,
      cell_overrides: Object.entries(st.cellOverrides).map(([k, v]) => `${k}=${v}`),
      assumption_overrides: Object.entries(st.kacOverrides).map(([k, v]) => `${k}=${v}`),
      cli_command: buildCliCommand(meta, st)
    };
  }

  function downloadStaticUpdatedJson() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const patch = buildStaticReviewPatch(meta, st);
    downloadBlob(`${meta.assessment_id}-v${meta.version}-review-patch.json`, JSON.stringify(patch, null, 2) + "\n", "application/json");
    toast("Downloaded review patch JSON; run the included CLI command to validate and finalize.");
  }

  async function reloadKeepDraft() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    st.conflict409 = false;
    st.feedback = null;
    await refreshWorkspace(false);
    toast("Reloaded latest record version while keeping your draft inputs.");
  }

  async function doStartReview() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/start-review`, {
      version: meta.version, reviewer: st.reviewer || null, if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) {
      if (res.status === 409) st.conflict409 = true;
      const errMsg = (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not claim assessment.");
      st.feedback = { kind: "err", text: errMsg };
      st.lcFeedback = { kind: "err", text: errMsg };
      renderWorkbench();
      return;
    }
    st.feedback = null;
    st.lcFeedback = null;
    st.conflict409 = false;
    toast(`Status updated to ${plainStatus(res.data.summary.status)}.`);
    await refreshWorkspace(false);
  }

  async function submitLiveReview() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    if (st.decision === "retract" && confirmRetractKey !== meta.key) {
      confirmRetractKey = meta.key;
      renderWorkbench();
      const box = document.querySelector("#weighInCard .errbox");
      if (box) box.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
      toast("Confirm permanent retraction in the Weigh-In card, then click Save (Retract) again.", true);
      return;
    }
    confirmRetractKey = null;
    const blindSummary = blindCallSummaryText(st);
    const ratFull = (st.revealedViaGate && blindSummary && st.rationale && !st.rationale.includes(blindSummary))
      ? `Blind call: ${blindSummary} | ${st.rationale}`
      : st.rationale;
    const body = {
      version: meta.version,
      decision: st.decision,
      reviewer: st.reviewer,
      rationale: ratFull,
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
      if (res.status === 409) st.conflict409 = true;
      st.feedback = {
        kind: "err",
        text: (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not save review.")
      };
      renderWorkbench();
      const eb = document.querySelector("#weighInCard .errbox");
      if (eb) eb.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
      return;
    }
    const sum = res.data.summary || {};
    const qMsg = (sum.quorum_met === false && sum.approvals) ? ` (approvals: ${sum.approvals})` : "";
    const warns = res.data.warnings || [];
    resetReviewDraft(st, sum.status || meta.status);
    st.feedback = warns.length ? { kind: "warn", text: warns.join("\n") } : null;
    toast(`Saved ${sum.decision} \u2192 ${plainStatus(sum.status)}${qMsg}.`);
    await refreshWorkspace(false);
  }

  function buildStampCliCommand(meta, st) {
    const q = v => quoteArg(v, shellKind);
    const parts = ["python scripts/cti_assess.py stamp-provenance", q(meta.path), "--no-env"];
    const m = (st.provModel || "").trim();
    const e = (st.provEffort || "").trim();
    const s = (st.provSource || "").trim();
    const x = (st.provExecMode || "").trim();
    if (m) parts.push("--model", q(m));
    if (e) parts.push("--reasoning-effort", q(e));
    if (s) parts.push("--model-source", q(s));
    if (x) parts.push("--execution-mode", q(x));
    return parts.join(" ");
  }

  function renderProvenanceDrawer(rec, meta, st, isBlind, isStrict, isConsumer) {
    if (isStrict || isConsumer) return "";
    const prov = rec.provenance || {};
    if (!st.provTouched) {
      st.provModel = prov.model || "";
      st.provEffort = prov.reasoning_effort || "";
      st.provSource = prov.model_source || "";
      st.provExecMode = prov.execution_mode || "";
    }
    const profLabel = formatModelProfile(prov);
    const revCount = (rec.reviews || []).length;
    const linkCount = (rec.links || []).length;
    const rightBits = [
      profLabel ? `<span class="mono">${esc(trunc(profLabel, 34))}</span>` : `model unset`,
      revCount ? `${revCount} review${revCount === 1 ? "" : "s"}` : "",
      linkCount ? `${linkCount} link${linkCount === 1 ? "" : "s"}` : ""
    ].filter(Boolean);
    const badge = `<span class="muted small">${rightBits.join(" &middot; ")}</span>`;
    const sourceHints = {
      runtime: "runtime",
      "user-declared": "user-declared",
      "self-reported": "self-reported"
    };
    const mSrcDisplay = prov.model_source ? (sourceHints[prov.model_source] || prov.model_source) : null;
    const provLine = [
      [prov.author_type, prov.agent_id].filter(Boolean).join(": "),
      prov.model ? `model ${prov.model}` : "model not recorded",
      prov.reasoning_effort ? `effort ${prov.reasoning_effort}` : "",
      mSrcDisplay ? `via ${mSrcDisplay}` : "",
      prov.execution_mode || ""
    ].filter(Boolean);

    let body = `<div class="small">
      <div class="between" style="gap:8px; margin-bottom:4px;">
        <span class="muted" style="font-weight:600;">Model &amp; execution provenance</span>
        ${!isBlind && !meta.is_terminal ? `<button type="button" class="ghost small" style="padding:2px 6px;" data-action="toggle-prov-edit">${st.provEditOpen ? "Close editor" : "Edit provenance"}</button>` : ""}
      </div>
      <div class="mono small">${esc(provLine.join(" \u00b7 "))}</div>
      ${(Array.isArray(prov.skill_chain) && prov.skill_chain.length) ? `<div class="muted small" style="margin-top:4px;"><strong>Skills:</strong> <span class="mono">${esc(prov.skill_chain.join(", "))}</span></div>` : ""}
      ${prov.prompt_or_workflow_ref ? `<div class="muted small" style="margin-top:3px;"><strong>Workflow:</strong> <span class="mono">${esc(prov.prompt_or_workflow_ref)}</span>${prov.prompt_template_hash ? ` (${esc(prov.prompt_template_hash)})` : ""}</div>` : ""}
      ${(!isBlind && prov.formal_workpaper_ref) ? `<div class="muted small" style="margin-top:3px;"><strong>Formal workpaper:</strong> <span class="mono">${esc(prov.formal_workpaper_ref)}</span></div>` : ""}
      ${prov.routing_rationale ? `<div class="muted small" style="margin-top:4px;"><strong>Routing:</strong> ${esc(prov.routing_rationale)}</div>` : ""}
    </div>`;

    if (!isBlind && !meta.is_terminal && st.provEditOpen) {
      const effOpts = meta.reasoning_effort_options || ["none", "low", "medium", "high", "max"];
      const srcOpts = meta.model_source_options || ["runtime", "user-declared", "self-reported"];
      const execOpts = meta.execution_mode_options || ["isolated-subagents", "single-context", "api-pipeline", "human-only"];
      const stampCli = buildStampCliCommand(meta, st);
      const disAttr = isReadOnlyLive() ? "disabled" : "";
      body += `<div class="subbox" style="margin-top:10px;">
        <div class="small" style="font-weight:600; margin-bottom:8px;">Stamp / Update Model Provenance</div>
        <div class="grid2">
          <div class="field"><label for="provModelInput">Model identifier</label><input id="provModelInput" type="text" class="mono" list="modelSuggestions" ${disAttr} value="${esc(st.provModel)}" data-input-action="prov" data-prov-field="provModel" placeholder="e.g. google/gemini-2.5-pro, anthropic/claude-opus-4-6" /></div>
          <div class="field"><label for="provEffortSel">Reasoning effort</label><select id="provEffortSel" ${disAttr} data-change-action="prov" data-prov-field="provEffort">
            <option value="" ${st.provEffort === "" ? "selected" : ""}>(unchanged / unset)</option>
            ${effOpts.map(v => `<option value="${esc(v)}" ${st.provEffort === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
          <div class="field"><label for="provSourceSel">Capture source</label><select id="provSourceSel" ${disAttr} data-change-action="prov" data-prov-field="provSource">
            <option value="" ${st.provSource === "" ? "selected" : ""}>(auto: user-declared)</option>
            ${srcOpts.map(v => `<option value="${esc(v)}" ${st.provSource === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
          <div class="field"><label for="provExecSel">Execution mode</label><select id="provExecSel" ${disAttr} data-change-action="prov" data-prov-field="provExecMode">
            <option value="" ${st.provExecMode === "" ? "selected" : ""}>(unchanged / unset)</option>
            ${execOpts.map(v => `<option value="${esc(v)}" ${st.provExecMode === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
        </div>
        <div class="between" style="margin-top:10px; gap:8px;">
          <span class="muted small">Leave unknown fields blank rather than guessing.</span>
          <div class="row" style="gap:6px;">
            <button type="button" class="secondary small" data-action="copy-stamp-cli">Copy CLI</button>
            <button type="button" class="secondary small" data-action="copy-clear-cli">Copy Clear CLI</button>
            ${BOOT.mode === "live" ? `<button type="button" class="warn small" ${disAttr} data-action="clear-prov">Clear Model</button>` : ""}
            ${BOOT.mode === "live" ? `<button type="button" class="primary small" ${disAttr} data-action="save-prov">Save Provenance</button>` : ""}
          </div>
        </div>
        ${BOOT.mode === "static" ? `<pre id="stampCliPreview" class="codebox mono" style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border);">${esc(stampCli)}</pre>` : ""}
        ${st.provFeedback ? `<div class="${st.provFeedback.kind === "err" ? "errbox" : "warnbox"}" role="${st.provFeedback.kind === "err" ? "alert" : "status"}">${esc(st.provFeedback.text)}</div>` : ""}
      </div>`;
    } else if (st.provFeedback) {
      body += `<div class="${st.provFeedback.kind === "err" ? "errbox" : "warnbox"}" role="${st.provFeedback.kind === "err" ? "alert" : "status"}">${esc(st.provFeedback.text)}</div>`;
    }

    const govBits = [];
    if (meta.owner) govBits.push(`Owner: ${meta.owner}`);
    if (meta.review_by) govBits.push(`Review by: ${String(meta.review_by).slice(0, 10)}`);
    if (meta.dissemination_clearance) govBits.push(`Clearance: ${meta.dissemination_clearance}`);
    if (govBits.length) {
      body += `<div class="card-divider small muted">${esc(govBits.join(" \u00b7 "))}</div>`;
    }

    if (rec.links && rec.links.length) {
      body += `<div class="card-divider small"><div class="muted" style="font-weight:600; margin-bottom:4px;">Connected links (${rec.links.length})</div>` +
        rec.links.map(lk => `<div style="margin-bottom:4px;"><span class="muted">${esc(lk.relationship)}</span> &rarr; <strong class="mono">${esc(lk.target_id)}</strong>${lk.note ? ` - <span class="muted">${esc(lk.note)}</span>` : ""}</div>`).join("") + `</div>`;
    }

    if (rec.reviews && rec.reviews.length) {
      body += `<div class="card-divider small"><div class="muted" style="font-weight:600; margin-bottom:6px;">Review history (${rec.reviews.length})</div>` +
        rec.reviews.map(rv => `<div class="subbox small" style="margin-bottom:6px;">
          <div class="between"><span><strong>${esc(rv.review_id)}</strong> &middot; ${esc(rv.reviewer)} &middot; <strong>${esc(rv.decision)}</strong></span><span class="muted">${esc(rv.reviewed_at)}</span></div>
          <div style="margin-top:4px;">${esc(rv.rationale || "")}</div>
          ${(rv.changes_made && rv.changes_made.length) ? `<div class="muted" style="margin-top:3px;">Changes: ${esc(rv.changes_made.join("; "))}</div>` : ""}
          ${rv.audit_hash ? `<div class="muted mono" style="font-size:11.5px; margin-top:3px; overflow-wrap:anywhere;">hash: ${esc(rv.audit_hash)}</div>` : ""}
        </div>`).join("") + `</div>`;
    }

    body += renderLifecycleControls(meta, st);

    const openDef = Boolean(st.lcOpen || st.lastDownstream || st.provEditOpen || st.provFeedback);
    return drawerHtml("drawer-provenance", "Audit, provenance & lifecycle", badge, body, openDef);
  }

  async function submitStampProvenance() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const body = { version: meta.version, from_env: false, if_updated_at: meta.lock_timestamp };
    if ((st.provModel || "").trim()) body.model = st.provModel.trim();
    if ((st.provEffort || "").trim()) body.reasoning_effort = st.provEffort.trim();
    if ((st.provSource || "").trim()) body.model_source = st.provSource.trim();
    if ((st.provExecMode || "").trim()) body.execution_mode = st.provExecMode.trim();
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/stamp-provenance`, body);
    if (!res.ok) {
      if (res.status === 409) st.conflict409 = true;
      st.provFeedback = { kind: "err", text: (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not stamp provenance.") };
      renderWorkbench();
      return;
    }
    st.provTouched = false;
    st.provEditOpen = false;
    st.provFeedback = (res.data.warnings && res.data.warnings.length) ? { kind: "warn", text: res.data.warnings.join("\n") } : null;
    toast("Model provenance saved.");
    await refreshWorkspace(false);
  }

  async function clearModelProvenance() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/stamp-provenance`, {
      version: meta.version, clear_model: true, from_env: false, if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) {
      st.provFeedback = { kind: "err", text: (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not clear model provenance.") };
      renderWorkbench();
      return;
    }
    st.provTouched = false;
    st.provEditOpen = false;
    st.provFeedback = (res.data.warnings && res.data.warnings.length) ? { kind: "warn", text: res.data.warnings.join("\n") } : null;
    toast("Model provenance cleared to null.");
    await refreshWorkspace(false);
  }

  async function doSupersede() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const payload = {
      version: meta.version,
      reviewer: (st.lcRev || "").trim(),
      rationale: (st.lcRat || "").trim(),
      keep_model_provenance: Boolean(st.lcKeepProv),
      keep_verified: Boolean(st.lcKeepVerified),
      if_updated_at: meta.lock_timestamp
    };
    if (st.lcModel && st.lcModel.trim()) payload.model = st.lcModel.trim();
    if (st.lcEffort && st.lcEffort.trim()) payload.reasoning_effort = st.lcEffort.trim();
    if (st.lcModelSrc && st.lcModelSrc.trim()) payload.model_source = st.lcModelSrc.trim();
    if (st.lcExecMode && st.lcExecMode.trim()) payload.execution_mode = st.lcExecMode.trim();
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/supersede`, payload);
    if (!res.ok) {
      const msg = (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Supersede failed.");
      st.lcFeedback = { kind: "err", text: msg };
      renderWorkbench();
      return;
    }
    const deps = (res.data.summary && res.data.summary.downstream_dependents) || [];
    const newVer = res.data.summary.new_version;
    st.lcOpen = "";
    st.lcRat = "";
    st.lcFeedback = null;
    toast(`Created ${meta.assessment_id} v${newVer}.${deps.length ? ` ${deps.length} downstream dependent(s) noted.` : ""}`);
    await refreshWorkspace(false);
    await loadAssessment(meta.assessment_id, newVer, true);
    if (deps.length && activePayload) {
      getState(activePayload.meta).lastDownstream = deps;
      renderWorkbench();
    }
  }

  async function doResolve() {
    if (!activePayload) return;
    const meta = activePayload.meta;
    const st = getState(meta);
    const res = await apiPost(`/api/assessments/${encodeURIComponent(meta.assessment_id)}/resolve`, {
      version: meta.version,
      outcome: st.lcOut,
      note: (st.lcNote || "").trim(),
      resolved_by: st.reviewer,
      force: Boolean(st.lcForce),
      if_updated_at: meta.lock_timestamp
    });
    if (!res.ok) {
      const msg = (res.data.errors && res.data.errors.length) ? res.data.errors.join("\n") : (res.data.error || "Could not record outcome.");
      st.lcFeedback = { kind: "err", text: msg };
      renderWorkbench();
      return;
    }
    st.lcOpen = "";
    st.lcNote = "";
    st.lcFeedback = null;
    toast(`Outcome recorded (${st.lcOut}).`);
    await refreshWorkspace(false);
  }

  function filterByModelProfile(modelVal, effortVal) {
    const fSearch = document.getElementById("fSearch");
    const fStatus = document.getElementById("fStatus");
    const fTier = document.getElementById("fTier");
    const fType = document.getElementById("fType");
    const fFragile = document.getElementById("fFragile");
    const fOverdue = document.getElementById("fOverdue");
    const fActive = document.getElementById("fActive");
    const fMod = document.getElementById("fModel");
    const fEff = document.getElementById("fEffort");
    const extra = document.getElementById("extraFilters");
    if (fSearch) fSearch.value = "";
    if (fStatus) fStatus.value = "all";
    if (fTier) fTier.value = "all";
    if (fType) fType.value = "all";
    if (fFragile) fFragile.checked = false;
    if (fOverdue) fOverdue.checked = false;
    if (fActive) fActive.checked = Boolean(modelsActiveOnly);
    if (extra) { extra.classList.remove("hidden"); document.getElementById("btnFilters").setAttribute("aria-expanded", "true"); }
    if (fMod) fMod.value = modelVal || "__unknown__";
    if (fEff) fEff.value = effortVal || "__unset__";
    if (!queueOpen) { queueOpen = true; updateHeader(); }
    renderArchive();
    switchTab("workbench");
  }

  function buildBatchStampCliCommand(selectedItems, clearModel) {
    const q = v => quoteArg(v, shellKind);
    const paths = selectedItems.map(i => i.path).filter(Boolean);
    if (!paths.length) return "";
    const parts = ["python", "scripts/cti_assess.py", "stamp-provenance", ...paths.map(q)];
    if (clearModel) {
      parts.push("--clear-model", "--no-env");
    } else {
      parts.push("--no-env");
      const m = (modelsBatch.model || "").trim();
      const e = (modelsBatch.effort || "").trim();
      const s = (modelsBatch.source || "").trim();
      const x = (modelsBatch.execMode || "").trim();
      if (m) parts.push("--model", q(m));
      if (e) parts.push("--reasoning-effort", q(e));
      if (s) parts.push("--model-source", q(s));
      if (x) parts.push("--execution-mode", q(x));
    }
    return parts.join(" ");
  }

  function getModelsScopedItems() {
    const allItems = workspace.items || [];
    const nonSuperseded = allItems.filter(i => i.status !== "superseded");
    return modelsActiveOnly ? allItems.filter(i => !INACTIVE_STATUSES.has(i.status)) : nonSuperseded;
  }

  function getModelsFilteredRows(items) {
    const hasMissingOrPh = items.some(i => !i.model || !String(i.model).trim() || isPlaceholderModel(i.model));
    const effectiveFilter = modelsFilter === "auto" ? (hasMissingOrPh ? "needs-model" : "all") : modelsFilter;
    const rows = items.filter(i => {
      const m = typeof i.model === "string" ? i.model.trim() : "";
      const isPh = isPlaceholderModel(m);
      if (effectiveFilter === "needs-model") return !m || isPh;
      if (effectiveFilter === "placeholder") return isPh;
      if (effectiveFilter === "recorded") return Boolean(m && !isPh);
      return true;
    });
    return { effectiveFilter, rows };
  }

  function updateModelsBatchButtons() {
    const selCount = modelsSelected.size;
    const lbl = document.getElementById("modelsSelCount");
    if (lbl) lbl.textContent = `${selCount} selected`;
    const btnStamp = document.getElementById("btnModelsBatchStamp");
    if (btnStamp) {
      btnStamp.textContent = `Stamp selected (${selCount})`;
      btnStamp.disabled = selCount === 0 || modelsBatch.busy || isReadOnlyLive();
    }
    const btnClear = document.getElementById("btnModelsBatchClear");
    if (btnClear) btnClear.disabled = selCount === 0 || modelsBatch.busy || isReadOnlyLive();
    const btnCli = document.getElementById("btnModelsBatchCli");
    if (btnCli) btnCli.disabled = selCount === 0;
  }

  async function submitBatchProvenance(clearModel) {
    if (BOOT.mode !== "live" || isReadOnlyLive() || modelsBatch.busy) return;
    const allItems = workspace.items || [];
    const byKey = new Map(allItems.map(i => [keyOf(i), i]));
    const selectedItems = Array.from(modelsSelected)
      .map(k => byKey.get(k))
      .filter(i => i && !["superseded", "retracted"].includes(i.status));
    if (!selectedItems.length) {
      modelsBatch.feedback = { kind: "warn", text: "Select one or more non-terminal assessments first." };
      renderModelsView();
      return;
    }
    const payload = {
      targets: selectedItems.map(i => ({ assessment_id: i.assessment_id, version: Number(i.version) })),
      clear_model: Boolean(clearModel)
    };
    if (!clearModel) {
      const m = (modelsBatch.model || "").trim();
      const e = (modelsBatch.effort || "").trim();
      const s = (modelsBatch.source || "").trim();
      const x = (modelsBatch.execMode || "").trim();
      if (!m && !e && !s && !x) {
        modelsBatch.feedback = { kind: "warn", text: "Enter a model identifier or pick at least one provenance field to stamp." };
        renderModelsView();
        return;
      }
      if (m) payload.model = m;
      if (e) payload.reasoning_effort = e;
      if (s) payload.model_source = s;
      if (x) payload.execution_mode = x;
    }
    modelsBatch.busy = true;
    modelsBatch.feedback = null;
    updateModelsBatchButtons();
    try {
      const res = await apiPost("/api/provenance/batch", payload);
      modelsBatch.busy = false;
      const d = res.data || {};
      const updated = Array.isArray(d.updated) ? d.updated : [];
      const skipped = Array.isArray(d.skipped) ? d.skipped : [];
      const failed = Array.isArray(d.failed) ? d.failed : [];
      const warnings = Array.isArray(d.warnings) ? d.warnings : [];
      if (!res.ok && !updated.length) {
        const msg = d.error || (failed.length ? failed.map(f => `${f.assessment_id}: ${(f.errors || []).join("; ")}`).join("\n") : "Batch update failed.");
        modelsBatch.feedback = { kind: "err", text: msg };
        renderModelsView();
        return;
      }
      updated.forEach(u => modelsSelected.delete(`${u.assessment_id}@v${u.version}`));
      const bits = [];
      if (updated.length) bits.push(`${clearModel ? "Cleared" : "Stamped"} ${updated.length} assessment${updated.length === 1 ? "" : "s"}`);
      if (skipped.length) bits.push(`${skipped.length} skipped`);
      if (failed.length) bits.push(`${failed.length} failed`);
      let text = bits.join(" \u00b7 ") + ".";
      if (warnings.length) text += ` ${warnings.join(" ")}`;
      if (failed.length) text += ` Errors: ${failed.map(f => `${f.assessment_id}: ${(f.errors || []).join("; ")}`).join(" | ")}`;
      modelsBatch.feedback = { kind: failed.length ? "warn" : (warnings.length ? "warn" : "ok"), text };
      toast(bits.join(", ") || "Provenance updated.");
      await refreshWorkspace(true);
    } catch (err) {
      modelsBatch.busy = false;
      modelsBatch.feedback = { kind: "err", text: err.message || "Batch update failed." };
      renderModelsView();
    }
  }

  function renderModelsView() {
    const root = document.getElementById("viewModels");
    if (!root) return;
    if (BOOT.is_single_file) {
      root.innerHTML = `<div class="card muted"><h1 class="page-title" style="font-size:18px; margin-bottom:6px;">Model Usage &amp; Calibration</h1>This is a single-file export; multi-assessment calibration and process audits require exporting a workspace directory.</div>`;
      return;
    }
    const allItems = workspace.items || [];
    const nonSuperseded = allItems.filter(i => i.status !== "superseded");
    const items = modelsActiveOnly ? allItems.filter(i => !INACTIVE_STATUSES.has(i.status)) : nonSuperseded;
    const supersededHiddenCount = allItems.length - nonSuperseded.length;
    const validKeySet = new Set(items.filter(i => !["superseded", "retracted"].includes(i.status)).map(i => keyOf(i)));
    Array.from(modelsSelected).forEach(k => { if (!validKeySet.has(k)) modelsSelected.delete(k); });

    const cal = (modelsActiveOnly && workspace.calibration_active && Object.keys(workspace.calibration_active).length)
      ? workspace.calibration_active
      : (workspace.calibration || {});
    const pa = cal.process_audit || {};
    const paByModel = pa.by_model || {};
    const brierByModel = cal.by_model || {};

    const validRecordedCount = items.filter(i => typeof i.model === "string" && i.model.trim() && !isPlaceholderModel(i.model)).length;
    const placeholderCount = items.filter(i => isPlaceholderModel(i.model)).length;
    const unrecordedCount = items.filter(i => !i.model || !String(i.model).trim()).length;
    const needsModelCount = unrecordedCount + placeholderCount;

    const groups = {};
    const ensureGroup = (key, mVal, eVal) => {
      if (!groups[key]) {
        groups[key] = {
          key, model: mVal || null, effort: eVal || null, count: 0,
          waiting: 0, approved: 0, gap: 0, deferred: 0, inactive: 0,
          execModes: new Set(), modelSources: new Set()
        };
      }
      return groups[key];
    };
    items.forEach(i => {
      const g = ensureGroup(modelProfileKey(i), i.model, i.reasoning_effort);
      g.count += 1;
      if (["ai-candidate", "in-review", "needs-review"].includes(i.status)) g.waiting += 1;
      else if (["endorsed", "amended", "human-authored"].includes(i.status)) g.approved += 1;
      else if (i.status === "collection-gap") g.gap += 1;
      else if (i.status === "deferred") g.deferred += 1;
      else if (["rejected", "retracted"].includes(i.status)) g.inactive += 1;
      if (i.execution_mode) g.execModes.add(i.execution_mode);
      if (i.model_source) g.modelSources.add(i.model_source);
    });
    Object.keys(paByModel).forEach(k => {
      if (!groups[k]) { const parts = k.split("@"); ensureGroup(k, parts[0] === "unknown" ? null : parts[0], parts[1] || null); }
    });
    Object.keys(brierByModel).forEach(k => {
      if (!groups[k]) { const parts = k.split("@"); ensureGroup(k, parts[0] === "unknown" ? null : parts[0], parts[1] || null); }
    });
    const sortedKeys = Object.keys(groups).sort((a, b) => {
      if (a === "unknown" && b !== "unknown") return 1;
      if (b === "unknown" && a !== "unknown") return -1;
      const aPh = isPlaceholderModel(groups[a].model);
      const bPh = isPlaceholderModel(groups[b].model);
      if (aPh !== bPh) return aPh ? 1 : -1;
      return groups[b].count - groups[a].count || a.localeCompare(b);
    });

    const aiBrierTxt = (cal.ai_mean_brier !== null && cal.ai_mean_brier !== undefined) ? Number(cal.ai_mean_brier).toFixed(4) : "-";
    const effBrierTxt = (cal.effective_mean_brier !== null && cal.effective_mean_brier !== undefined) ? Number(cal.effective_mean_brier).toFixed(4) : "-";
    const paired = cal.paired_ai_vs_human || {};
    const resCount = Number(cal.resolved_count || 0);
    const showBrierCol = resCount > 0 || Object.keys(brierByModel).length > 0;
    const revCount = Number(pa.reviewed_count || 0);
    const revPct = items.length ? Math.round((revCount / items.length) * 100) : 0;
    const amendCount = Number((pa.decisions || {}).amended || 0);
    const unanchCount = Number(pa.unanchored_review_count || 0);

    let html = `<div class="between" style="margin-bottom:14px;">
      <div>
        <h1 class="page-title">Model Usage &amp; Calibration</h1>
        <div class="muted small">Track and stamp which models drafted each assessment, spot unrecorded or placeholder entries, and measure human amendment rates${resCount ? " and binary outcome Brier scores" : ""}.</div>
      </div>
      <label class="row small muted" style="gap:6px; cursor:pointer;"><input type="checkbox" id="modelsActiveChk" ${modelsActiveOnly ? "checked" : ""} data-change-action="models-active" /> Active assessments only</label>
    </div>`;

    const kpi1Sub = `${allItems.length} total indexed${!modelsActiveOnly && supersededHiddenCount > 0 ? ` &middot; ${supersededHiddenCount} superseded excluded` : ""}`;
    const kpi2Sub = `${unrecordedCount} unrecorded` + (placeholderCount > 0 ? ` &middot; <span style="color:var(--warning); font-weight:600;">${placeholderCount} placeholder</span>` : "");
    html += `<div class="grid-kpi">
      <div class="card" style="margin-bottom:0; padding:14px 16px;">
        <div class="muted small">Assessments</div>
        <div class="tabular" style="font-size:22px; font-weight:700; margin-top:2px;">${items.length}</div>
        <div class="muted small">${kpi1Sub}</div>
      </div>
      <div class="card" style="margin-bottom:0; padding:14px 16px;">
        <div class="muted small">Recorded Model</div>
        <div class="tabular" style="font-size:22px; font-weight:700; margin-top:2px;">${validRecordedCount} / ${items.length}</div>
        <div class="muted small">${kpi2Sub}</div>
      </div>
      <div class="card" style="margin-bottom:0; padding:14px 16px;">
        <div class="muted small">Human Review Rate</div>
        <div class="tabular" style="font-size:22px; font-weight:700; margin-top:2px;">${revPct}%</div>
        <div class="muted small">${revCount} of ${items.length} reviewed &middot; ${amendCount} amended &middot; ${unanchCount} blind</div>
      </div>
      <div class="card" style="margin-bottom:0; padding:14px 16px;">
        <div class="muted small" title="Brier score: 0.0 is perfect, lower is better">Outcome Calibration</div>
        <div class="tabular" style="font-size:${resCount ? "17px" : "14px"}; font-weight:700; margin-top:4px;">${resCount ? `AI ${aiBrierTxt} vs Eff ${effBrierTxt}` : "No resolved outcomes yet"}</div>
        <div class="muted small">${resCount} binary resolved${paired.brier_delta !== null && paired.brier_delta !== undefined ? ` &middot; \u0394 ${Number(paired.brier_delta).toFixed(4)}` : ""}</div>
      </div>
    </div>`;

    html += `<div class="card">
      <h2 class="step-kicker" style="margin-bottom:8px;">By Model Profile</h2>
      <div class="tbl-wrap" tabindex="0" role="region" aria-label="Model profile summary table"><table aria-label="Model profiles">
        <thead><tr><th scope="col">Model Profile</th><th scope="col">Assessments</th><th scope="col">Capture Sources</th><th scope="col">Execution Modes</th><th scope="col" title="Reviewed count / amended count (probability downgraded)">Reviewed / Amended</th>${showBrierCol ? `<th scope="col" title="Mean squared probability error for AI drafts (0.0 = perfect, lower is better)">Mean AI Brier</th>` : ""}</tr></thead>
        <tbody>`;
    const profColSpan = showBrierCol ? 6 : 5;
    if (!sortedKeys.length) {
      html += `<tr><td colspan="${profColSpan}" class="muted">No assessments found in this workspace.</td></tr>`;
    } else {
      sortedKeys.forEach(k => {
        const g = groups[k];
        const pm = paByModel[k] || {};
        const mb = brierByModel[k];
        const isPh = isPlaceholderModel(g.model);
        const statusBits = [];
        if (g.waiting) statusBits.push(`${g.waiting} waiting`);
        if (g.approved) statusBits.push(`${g.approved} approved`);
        if (g.gap) statusBits.push(`${g.gap} gap`);
        if (g.deferred) statusBits.push(`${g.deferred} deferred`);
        if (g.inactive) statusBits.push(`${g.inactive} closed`);
        const srcHtml = g.modelSources.size
          ? `<span class="mono small muted">${esc(Array.from(g.modelSources).sort().join(", "))}</span>`
          : `<span class="muted">-</span>`;
        const emHtml = g.execModes.size
          ? `<span class="mono small muted">${esc(Array.from(g.execModes).sort().join(", "))}</span>`
          : `<span class="muted">-</span>`;
        const revTxt = pm.reviewed
          ? `${pm.reviewed} / ${pm.amended || 0}${pm.prob_downgraded ? ` (${pm.prob_downgraded} prob\u2193)` : ""}`
          : `<span class="muted">-</span>`;
        const brierVal = (mb !== undefined && mb !== null) ? Number(mb).toFixed(4) : "-";
        const filterMod = g.model ? g.model : "__unknown__";
        const filterEff = g.effort ? g.effort : "__unset__";
        const phBadge = isPh ? `<span class="pill warn" style="margin-left:6px; font-size:11px;" title="Generic placeholder model name; replace with a concrete model ID or clear to null">placeholder</span>` : "";
        html += `<tr>
          <td><button type="button" class="ghost mono small" style="padding:2px 6px; color:var(--primary-text); font-weight:600; text-align:left;" data-action="filter-model" data-model="${esc(filterMod)}" data-effort="${esc(filterEff)}" title="Filter queue to this model profile">${esc(k)}</button>${phBadge}</td>
          <td class="tabular"><strong>${g.count}</strong>${statusBits.length ? ` <span class="muted small">(${esc(statusBits.join(", "))})</span>` : ""}</td>
          <td>${srcHtml}</td>
          <td>${emHtml}</td>
          <td class="mono tabular">${revTxt}</td>
          ${showBrierCol ? `<td class="mono tabular">${brierVal}</td>` : ""}
        </tr>`;
      });
    }
    html += `</tbody></table></div></div>`;

    // Record & Audit Model Provenance (inline & batch stamping)
    const { effectiveFilter, rows: tableRows } = getModelsFilteredRows(items);
    const selectableVisible = tableRows.filter(i => !["superseded", "retracted"].includes(i.status));
    const allVisibleSelected = selectableVisible.length > 0 && selectableVisible.every(i => modelsSelected.has(keyOf(i)));
    const selCount = modelsSelected.size;
    const roLive = BOOT.mode !== "live" || isReadOnlyLive();
    const effOpts = ["none", "low", "medium", "high", "max"];
    const srcOpts = ["user-declared", "runtime", "self-reported"];
    const execOpts = ["isolated-subagents", "single-context", "api-pipeline", "human-only"];

    const filterButtons = [
      ["all", `All (${items.length})`],
      ["needs-model", `Needs model (${needsModelCount})`],
      ...(placeholderCount > 0 ? [["placeholder", `Placeholders (${placeholderCount})`]] : []),
      ["recorded", `Recorded (${validRecordedCount})`]
    ].map(([id, label]) =>
      `<button type="button" class="${effectiveFilter === id ? "primary" : "secondary"} small" aria-pressed="${effectiveFilter === id ? "true" : "false"}" data-action="models-filter" data-filter="${esc(id)}">${esc(label)}</button>`
    ).join("");

    html += `<div class="card">
      <div class="between" style="margin-bottom:10px; gap:8px; flex-wrap:wrap;">
        <div>
          <h2 class="step-kicker" style="margin:0;">Record &amp; Audit Model Provenance</h2>
          <div class="muted small">Select one or more assessments below to stamp model metadata in bulk. Unknown models stay <span class="mono">null</span> rather than guessing.</div>
        </div>
        <div class="row" style="gap:6px; flex-wrap:wrap;" role="group" aria-label="Filter assessments by model status">${filterButtons}</div>
      </div>

      <div class="subbox" style="margin-bottom:10px;">
        <div class="between" style="margin-bottom:8px; gap:8px; flex-wrap:wrap;">
          <span class="small" style="font-weight:600;">Batch Stamp Toolbar &middot; <span id="modelsSelCount" class="muted">${selCount} selected</span></span>
          <div class="row" style="gap:4px; flex-wrap:wrap;">
            <button type="button" class="ghost small" data-action="models-sel-visible" ${selectableVisible.length ? "" : "disabled"}>Select visible</button>
            <button type="button" class="ghost small" data-action="models-sel-unrecorded" ${unrecordedCount ? "" : "disabled"}>Select unrecorded</button>
            ${placeholderCount > 0 ? `<button type="button" class="ghost small" data-action="models-sel-placeholders">Select placeholders</button>` : ""}
            <button type="button" class="ghost small" data-action="models-sel-clear" ${selCount ? "" : "disabled"}>Clear</button>
          </div>
        </div>
        <div class="grid2">
          <div class="field"><label for="modelsBatchModel">Model identifier</label><input id="modelsBatchModel" type="text" class="mono" list="modelSuggestions" value="${esc(modelsBatch.model)}" data-input-action="models-batch" data-batch-field="model" placeholder="e.g. google/gemini-2.5-pro" /></div>
          <div class="field"><label for="modelsBatchEffort">Reasoning effort</label><select id="modelsBatchEffort" data-change-action="models-batch" data-batch-field="effort">
            <option value="" ${modelsBatch.effort === "" ? "selected" : ""}>(unchanged)</option>
            ${effOpts.map(v => `<option value="${esc(v)}" ${modelsBatch.effort === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
          <div class="field"><label for="modelsBatchSource">Capture source</label><select id="modelsBatchSource" data-change-action="models-batch" data-batch-field="source">
            <option value="" ${modelsBatch.source === "" ? "selected" : ""}>(auto: user-declared)</option>
            ${srcOpts.map(v => `<option value="${esc(v)}" ${modelsBatch.source === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
          <div class="field"><label for="modelsBatchExec">Execution mode</label><select id="modelsBatchExec" data-change-action="models-batch" data-batch-field="execMode">
            <option value="" ${modelsBatch.execMode === "" ? "selected" : ""}>(unchanged)</option>
            ${execOpts.map(v => `<option value="${esc(v)}" ${modelsBatch.execMode === v ? "selected" : ""}>${esc(v)}</option>`).join("")}
          </select></div>
        </div>
        <div class="between" style="margin-top:10px; gap:8px; flex-wrap:wrap;">
          <span class="muted small">${roLive ? (BOOT.mode === "static" ? "Static export: use Copy CLI to stamp locally." : "Read-only mode: use Copy CLI to stamp locally.") : "Leave fields unchanged if you only want to update specific properties."}</span>
          <div class="row" style="gap:6px; flex-wrap:wrap;">
            <button type="button" id="btnModelsBatchCli" class="secondary small" ${selCount === 0 ? "disabled" : ""} data-action="models-batch-cli">Copy CLI</button>
            ${!roLive ? `<button type="button" id="btnModelsBatchClear" class="warn small" ${selCount === 0 || modelsBatch.busy ? "disabled" : ""} data-action="models-batch-clear">Clear model</button>` : ""}
            ${!roLive ? `<button type="button" id="btnModelsBatchStamp" class="primary small" ${selCount === 0 || modelsBatch.busy ? "disabled" : ""} data-action="models-batch-stamp">Stamp selected (${selCount})</button>` : ""}
          </div>
        </div>
        ${modelsBatch.feedback ? `<div class="${modelsBatch.feedback.kind === "err" ? "errbox" : (modelsBatch.feedback.kind === "ok" ? "okbox" : "warnbox")}" role="${modelsBatch.feedback.kind === "err" ? "alert" : "status"}">${esc(modelsBatch.feedback.text)}</div>` : ""}
      </div>

      <div class="tbl-wrap" tabindex="0" role="region" aria-label="Per-assessment model provenance table"><table aria-label="Assessment model provenance">
        <thead><tr>
          <th scope="col" style="width:32px;"><input type="checkbox" aria-label="Select all visible assessments" ${allVisibleSelected ? "checked" : ""} ${selectableVisible.length ? "" : "disabled"} data-change-action="models-all-chk" /></th>
          <th scope="col">Assessment</th>
          <th scope="col">Status</th>
          <th scope="col">Model &amp; Effort</th>
          <th scope="col">Source</th>
          <th scope="col">Execution Mode</th>
        </tr></thead>
        <tbody>`;
    if (!tableRows.length) {
      html += `<tr><td colspan="6" class="muted">No assessments match this filter.</td></tr>`;
    } else {
      tableRows.forEach(i => {
        const k = keyOf(i);
        const isTerm = ["superseded", "retracted"].includes(i.status);
        const checked = modelsSelected.has(k);
        const prof = formatModelProfile(i);
        const isPh = isPlaceholderModel(i.model);
        const label = i.title || i.question || "";
        const modelHtml = prof
          ? `<span class="mono small">${esc(prof)}</span>${isPh ? `<span class="pill warn" style="margin-left:6px; font-size:11px;">placeholder</span>` : ""}`
          : `<span class="muted small">Unrecorded</span>`;
        html += `<tr>
          <td><input type="checkbox" aria-label="Select ${esc(i.assessment_id)}" ${checked ? "checked" : ""} ${isTerm ? 'disabled title="Terminal records require CLI --force"' : ""} data-change-action="models-row-chk" data-key="${esc(k)}" /></td>
          <td>
            <button type="button" class="ghost mono small" style="padding:1px 4px; color:var(--primary-text); font-weight:600;" data-action="select-asm" data-aid="${esc(i.assessment_id)}" data-ver="${Number(i.version)}">${esc(i.assessment_id)}${Number(i.version) > 1 ? ` v${Number(i.version)}` : ""}</button>
            ${label ? `<div class="muted small" style="max-width:340px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(label)}</div>` : ""}
          </td>
          <td><span class="pill ${statusTone(i.status)}" style="font-size:11px;">${esc(plainStatus(i.status))}</span></td>
          <td>${modelHtml}</td>
          <td class="mono small muted">${i.model_source ? esc(i.model_source) : "-"}</td>
          <td class="mono small muted">${i.execution_mode ? esc(i.execution_mode) : "-"}</td>
        </tr>`;
      });
    }
    html += `</tbody></table></div></div>`;

    const decs = pa.decisions || {};
    const pShifts = pa.probability_shifts || {};
    const cShifts = pa.confidence_shifts || {};
    const resBd = cal.resolution_breakdown || {};
    const paAgents = Object.entries(pa.by_agent || {});
    const paRevs = Object.entries(pa.by_reviewer || {});
    const paClaims = Object.entries(pa.by_claim_type || {});
    html += `<div class="card">
      <h2 class="step-kicker" style="margin-bottom:8px;">Process Audit Summary</h2>
      <div class="grid2">
        <div class="subbox small">
          <div class="muted" style="font-weight:600; margin-bottom:4px;">Decisions</div>
          <div class="tabular">Endorsed: <strong>${decs.endorsed || 0}</strong> &middot; Amended: <strong>${decs.amended || 0}</strong> &middot; Rejected: <strong>${decs.rejected || 0}</strong> &middot; Retracted: <strong>${decs.retracted || 0}</strong></div>
          <div class="muted tabular" style="margin-top:4px;">Overrides: ${pa.total_cell_overrides || 0} ACH cell &middot; ${pa.total_assumption_overrides || 0} assumption</div>
        </div>
        <div class="subbox small">
          <div class="muted" style="font-weight:600; margin-bottom:4px;">AI &rarr; Human Shifts &amp; Resolutions</div>
          <div class="tabular">Probability: \u2191${pShifts.upgraded || 0} &middot; \u2193${pShifts.downgraded || 0} &middot; =${pShifts.unchanged || 0} &nbsp;|&nbsp; Confidence: \u2191${cShifts.upgraded || 0} &middot; \u2193${cShifts.downgraded || 0} &middot; =${cShifts.unchanged || 0}</div>
          <div class="muted tabular" style="margin-top:4px;">Outcomes: ${resBd.confirmed || 0} confirmed &middot; ${resBd.falsified || 0} falsified &middot; ${resBd["prevented-by-action"] || 0} prevented &middot; ${resBd.indeterminate || 0} indet. &middot; ${resBd.unresolved || 0} unresolved</div>
        </div>
      </div>`;
    if (paAgents.length || paRevs.length || paClaims.length) {
      let bdHtml = `<div class="grid3" style="margin-top:8px;">`;
      if (paAgents.length) {
        bdHtml += `<div class="subbox small"><div class="muted" style="font-weight:600; margin-bottom:4px;">By Agent</div>` +
          paAgents.map(([ag, s]) => `<div class="between"><span class="mono">${esc(ag)}</span><span class="tabular">${s.reviewed || 0} rev / ${s.amended || 0} amd</span></div>`).join("") + `</div>`;
      }
      if (paRevs.length) {
        bdHtml += `<div class="subbox small"><div class="muted" style="font-weight:600; margin-bottom:4px;">By Reviewer</div>` +
          paRevs.map(([rv, s]) => `<div class="between"><span class="mono">${esc(rv)}</span><span class="tabular">${s.endorsed || 0}E/${s.amended || 0}A/${s.rejected || 0}R (${s.unanchored || 0} blind)</span></div>`).join("") + `</div>`;
      }
      if (paClaims.length) {
        bdHtml += `<div class="subbox small"><div class="muted" style="font-weight:600; margin-bottom:4px;">By Claim Type</div>` +
          paClaims.map(([ct, s]) => `<div class="between"><span>${esc(ct.replace(/-/g, " "))}</span><span class="tabular">${s.reviewed || 0} rev / ${s.amended || 0} amd</span></div>`).join("") + `</div>`;
      }
      bdHtml += `</div>`;
      html += `<details class="inline-more" style="margin-top:10px;"><summary>Breakdowns (agent, reviewer, type)</summary>${bdHtml}</details>`;
    }
    html += `</div>`;

    const calItems = Array.isArray(cal.items) ? cal.items : [];
    if (calItems.length) {
      html += `<div class="card">
        <h2 class="step-kicker" style="margin-bottom:8px;">Resolved Outcomes (Brier Scoring)</h2>
        <div class="tbl-wrap" tabindex="0" role="region" aria-label="Resolved outcomes table"><table aria-label="Resolved outcomes"><thead><tr><th scope="col">Assessment</th><th scope="col">Model Profile</th><th scope="col">Outcome</th><th scope="col">AI Brier</th><th scope="col">Effective Brier</th></tr></thead><tbody>` +
        calItems.map(it => `<tr>
          <td class="mono">${esc(it.assessment_id)}</td>
          <td class="mono">${esc(it.model_profile || "unknown")}</td>
          <td><span class="pill">${esc(it.outcome)}</span></td>
          <td class="mono tabular">${it.ai_brier !== undefined ? Number(it.ai_brier).toFixed(4) : "-"}</td>
          <td class="mono tabular">${it.effective_brier !== undefined ? Number(it.effective_brier).toFixed(4) : "-"}</td>
        </tr>`).join("") + `</tbody></table></div></div>`;
    }
    html += `<div class="small muted">Tip: Run <span class="mono">python scripts/cti_assess.py stamp-provenance &lt;file&gt; --auto</span> for per-session runtime capture (automatic in Antigravity via <span class="mono">.agents/hooks.json</span>), or <span class="mono">stamp-provenance --dir assessments --only-missing --include-placeholders --model ...</span> to backfill manually.</div>`;
    root.innerHTML = html;
  }

  // GRAPH & FULL-PARITY BLAST RADIUS
  function parseTargetToken(raw) {
    const t = String(raw || "").trim();
    if (!t) return { base: "", ver: null, anchor: null, raw: t };
    const norm = t.startsWith("ext:") ? t.slice(4) : t;
    const hashParts = norm.split("#");
    const left = hashParts[0];
    const anchor = hashParts.length > 1 ? hashParts.slice(1).join("#") : null;
    const vMatch = left.match(/^(.+)@v(\d+)$/);
    if (vMatch) return { base: vMatch[1], ver: Number(vMatch[2]), anchor, raw: norm };
    return { base: left, ver: null, anchor, raw: norm };
  }

  function localBlast(target) {
    const g = workspace.graph || { nodes: [], edges: [] };
    const nodes = g.nodes || [];
    const edges = g.edges || [];
    const nodeById = new Map(nodes.map(n => [n.id, n]));
    const rawTarget = String(target || "").trim();
    const tok = parseTargetToken(rawTarget);
    const isSourceGroup = rawTarget.startsWith("grp:");
    const isBaseUrl = !isSourceGroup && tok.raw.includes("://") && !tok.anchor && !tok.raw.startsWith("internal://assessments/");
    const TRANSITIVE_RELS = new Set(["supported_by", "refines", "depends_on", "cites_assessment"]);

    const seedIds = new Set();
    const seedAsmBases = new Set();
    nodes.forEach(n => {
      if (n.id === rawTarget || n.id === tok.raw || n.id === `ext:${tok.raw}`) seedIds.add(n.id);
      if (n.kind === "assessment" && n.assessment_id === tok.base && (tok.ver === null || n.version === tok.ver)) {
        if (!tok.anchor) {
          seedIds.add(n.id);
          if (n.is_active || tok.ver === null) seedAsmBases.add(n.assessment_id);
        }
      }
      if (n.kind === "assumption" && tok.anchor && n.id === `${tok.base}#${tok.anchor}`) seedIds.add(n.id);
    });
    if (!isSourceGroup && !tok.anchor && seedAsmBases.size) {
      nodes.forEach(n => {
        if (n.kind === "assumption" && seedAsmBases.has(n.assessment_id)) seedIds.add(n.id);
      });
    }

    const srcAdj = new Map();
    const directAdj = new Map();
    const transAdj = new Map();
    const pushMap = (m, k, v) => {
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(v);
    };
    edges.forEach(e => {
      if (e.rel === "supersedes" || e.rel === "has_assumption") return;
      if (e.rel === "source_group") {
        pushMap(srcAdj, e.source, e);
        return;
      }
      pushMap(directAdj, e.source, e);
      if (TRANSITIVE_RELS.has(e.rel)) {
        pushMap(transAdj, e.source, e);
        const srcNode = nodeById.get(e.source);
        if (srcNode && srcNode.kind === "assumption" && srcNode.parent_id) {
          pushMap(transAdj, srcNode.parent_id, e);
        }
      }
    });

    const direct = {};
    const transitive = {};
    const queue = [];
    const seen = new Set();
    const addReason = (bucket, aid, msg) => {
      if (!bucket[aid]) bucket[aid] = [];
      if (!bucket[aid].includes(msg)) bucket[aid].push(msg);
    };

    // Match evidence source_ref / base URL / snapshot_ref / interop.stix_refs
    if (!isSourceGroup && rawTarget) {
      nodes.forEach(n => {
        if (n.kind !== "assessment" || !n.is_active) return;
        const aid = n.assessment_id;
        let hit = false;
        (n.evidence_refs || []).forEach(ev => {
          const sref = String(ev.source_ref || "");
          const snapRef = String(ev.snapshot_ref || "");
          if (sref && (sref === rawTarget || sref === tok.raw || (isBaseUrl && sref.split("#", 1)[0] === tok.raw))) {
            addReason(direct, aid, `evidence:${ev.id || "?"} -> ${sref}`);
            hit = true;
          }
          if (snapRef && (snapRef === rawTarget || snapRef === tok.raw)) {
            addReason(direct, aid, `evidence:${ev.id || "?"} -> ${snapRef}`);
            hit = true;
          }
        });
        (n.stix_refs || []).forEach(sr => {
          const s = String(sr || "");
          if (s && (s === rawTarget || s === tok.raw)) {
            addReason(direct, aid, `interop:stix_ref -> ${s}`);
            hit = true;
          }
        });
        if (hit && !seen.has(n.id)) {
          seen.add(n.id);
          queue.push([n.id, aid]);
        }
      });
    }

    seedIds.forEach(sid => {
      const seedEdges = sid.startsWith("grp:") ? (srcAdj.get(sid) || []) : (directAdj.get(sid) || []);
      seedEdges.forEach(e => {
        const tgt = nodeById.get(e.target);
        if (!tgt || tgt.kind !== "assessment" || !tgt.is_active) return;
        const aid = tgt.assessment_id;
        if (!isSourceGroup && !tok.anchor && aid === tok.base) return;
        addReason(direct, aid, `${e.rel} -> ${sid}`);
        if (!seen.has(e.target)) {
          seen.add(e.target);
          queue.push([e.target, aid]);
        }
      });
    });

    while (queue.length) {
      const [curId, curAid] = queue.shift();
      (transAdj.get(curId) || []).forEach(e => {
        const tgt = nodeById.get(e.target);
        if (!tgt || tgt.kind !== "assessment" || !tgt.is_active) return;
        const aid = tgt.assessment_id;
        if (!isSourceGroup && !tok.anchor && aid === tok.base) return;
        if (!direct[aid]) {
          addReason(transitive, aid, `${e.rel} via ${curAid}`);
        }
        if (!seen.has(e.target)) {
          seen.add(e.target);
          queue.push([e.target, aid]);
        }
      });
    }
    const ids = Array.from(new Set([...Object.keys(direct), ...Object.keys(transitive)])).sort();
    return { target: rawTarget, direct, transitive, impacted_ids: ids, impacted_count: ids.length };
  }

  function computeNeighborhood(rawGraph, target, selectedNodeId) {
    const nodes = rawGraph.nodes || [];
    const edges = rawGraph.edges || [];
    const nodeById = new Map(nodes.map(n => [n.id, n]));
    const seedIds = new Set();
    const downstreamIds = new Set();
    const upstreamIds = new Set();
    const upstreamDirect = [];

    if (!target && !selectedNodeId) {
      return { seedIds, downstreamIds, upstreamIds, upstreamDirect };
    }
    if (selectedNodeId && nodeById.has(selectedNodeId)) {
      seedIds.add(selectedNodeId);
    }
    if (target) {
      const tok = parseTargetToken(target);
      nodes.forEach(n => {
        if (n.id === target || n.id === tok.raw || n.id === `ext:${tok.raw}`) seedIds.add(n.id);
        if (n.kind === "assessment" && n.assessment_id === tok.base && (tok.ver === null || n.version === tok.ver) && !tok.anchor) {
          seedIds.add(n.id);
        }
        if (n.kind === "assumption" && tok.anchor && n.id === `${tok.base}#${tok.anchor}`) seedIds.add(n.id);
      });
    }

    seedIds.forEach(sid => downstreamIds.add(sid));
    if (activeBlast) {
      (activeBlast.impacted_ids || []).forEach(aid => {
        nodes.forEach(n => {
          if (n.kind === "assessment" && n.assessment_id === aid && n.is_active) downstreamIds.add(n.id);
        });
      });
    }

    // Light up intermediate #A# assumption nodes whose parent and target are both in downstreamIds
    for (let pass = 0; pass < 4; pass++) {
      let added = false;
      nodes.forEach(n => {
        if (n.kind !== "assumption" || downstreamIds.has(n.id)) return;
        if (n.parent_id && downstreamIds.has(n.parent_id)) {
          const hitsDown = edges.some(e => e.source === n.id && downstreamIds.has(e.target) && e.target !== n.parent_id);
          if (hitsDown) {
            downstreamIds.add(n.id);
            added = true;
          }
        }
      });
      if (!added) break;
    }

    // Reverse lookup for upstream dependencies of seedIds
    const inAdj = new Map();
    edges.forEach(e => {
      if (!inAdj.has(e.target)) inAdj.set(e.target, []);
      inAdj.get(e.target).push(e);
    });
    const upSeen = new Set();
    const seenDirectKey = new Set();
    const q = [];
    seedIds.forEach(sid => {
      (inAdj.get(sid) || []).forEach(e => {
        const src = nodeById.get(e.source);
        if (!src || e.source === sid) return;
        const dKey = `${e.source}|${e.rel}`;
        if (!seenDirectKey.has(dKey)) {
          seenDirectKey.add(dKey);
          upstreamDirect.push({ nodeId: e.source, node: src, rel: e.rel, label: e.label, note: e.note });
        }
        if (!seedIds.has(e.source)) upstreamIds.add(e.source);
        if (src.kind !== "source_group" && !upSeen.has(e.source)) {
          upSeen.add(e.source);
          q.push(e.source);
        }
      });
    });
    while (q.length) {
      const cur = q.shift();
      (inAdj.get(cur) || []).forEach(e => {
        const src = nodeById.get(e.source);
        if (!src || e.source === cur || src.kind === "source_group") return;
        if (!seedIds.has(e.source)) upstreamIds.add(e.source);
        if (!upSeen.has(e.source)) {
          upSeen.add(e.source);
          q.push(e.source);
        }
      });
    }

    return { seedIds, downstreamIds, upstreamIds, upstreamDirect };
  }

  async function jumpBlast(target) {
    activeGraphNodeId = null;
    document.getElementById("blastInput").value = target;
    switchTab("graph");
    await runBlast(target);
  }

  async function runBlast(target) {
    const mySeq = ++blastReqSeq;
    try {
      const res = BOOT.mode === "static"
        ? localBlast(target)
        : await apiGet(`/api/blast-radius?target=${encodeURIComponent(target)}`);
      if (mySeq !== blastReqSeq) return;
      activeBlast = res;
      if (!activeGraphNodeId) {
        const rawNodes = (workspace.graph && workspace.graph.nodes) || [];
        const tok = parseTargetToken(target);
        const exact = rawNodes.find(n => n.id === target || n.id === tok.raw)
          || rawNodes.find(n => n.kind === "assessment" && n.assessment_id === tok.base && !tok.anchor && (tok.ver === null ? n.is_active : n.version === tok.ver))
          || rawNodes.find(n => n.kind === "assessment" && n.assessment_id === tok.base && !tok.anchor)
          || rawNodes.find(n => n.kind === "assumption" && tok.anchor && n.id === `${tok.base}#${tok.anchor}`);
        if (exact) activeGraphNodeId = exact.id;
      }
      renderGraph(); renderBlastPanel();
    } catch (err) {
      if (mySeq !== blastReqSeq) return;
      toast(err.message, true);
    }
  }

  function layoutGraphClient(rawGraph, neighborhood) {
    const rawNodes = rawGraph.nodes || [];
    const rawEdges = rawGraph.edges || [];
    const seedIds = (neighborhood && neighborhood.seedIds) || new Set();
    const downstreamIds = (neighborhood && neighborhood.downstreamIds) || new Set();
    const upstreamIds = (neighborhood && neighborhood.upstreamIds) || new Set();
    const hasFocus = Boolean(graphFocusSelected && seedIds.size > 0);
    const focusSet = hasFocus ? new Set([...seedIds, ...downstreamIds, ...upstreamIds]) : null;

    const pool = rawNodes.filter(n => !(graphActiveOnly && n.kind === "assessment" && !n.is_active));
    const poolIds = new Set(pool.map(n => n.id));
    const poolById = new Map(pool.map(n => [n.id, n]));

    // Count shared source hubs & cross-assessment assumption references inside pool
    const sgAsmCount = new Map();
    const assumpRefCount = new Map();
    rawEdges.forEach(e => {
      if (!poolIds.has(e.source) || !poolIds.has(e.target)) return;
      const s = poolById.get(e.source), t = poolById.get(e.target);
      if (e.rel === "source_group" && s && s.kind === "source_group" && t && t.kind === "assessment") {
        if (!sgAsmCount.has(s.id)) sgAsmCount.set(s.id, new Set());
        sgAsmCount.get(s.id).add(t.id);
      }
      if (s && s.kind === "assumption" && t && t.kind === "assessment" && t.id !== s.parent_id) {
        if (!assumpRefCount.has(s.id)) assumpRefCount.set(s.id, new Set());
        assumpRefCount.get(s.id).add(t.id);
      }
    });

    const allSrcHubs = pool.filter(n => n.kind === "source_group");
    const sharedSourceCount = allSrcHubs.filter(n => (sgAsmCount.get(n.id) ? sgAsmCount.get(n.id).size : 0) >= 2).length;
    let hiddenLocalAssumptionCount = 0;

    let candidates = pool.filter(n => {
      if (n.kind === "source_group") {
        const cnt = sgAsmCount.get(n.id) ? sgAsmCount.get(n.id).size : 0;
        const keep = (graphShowSources && cnt >= 2) || seedIds.has(n.id);
        return keep && (!focusSet || focusSet.has(n.id));
      }
      if (n.kind === "assumption") {
        const refCnt = assumpRefCount.get(n.id) ? assumpRefCount.get(n.id).size : 0;
        const isShared = refCnt > 0;
        const keep = graphShowAllAssumptions || isShared || seedIds.has(n.id) || downstreamIds.has(n.id);
        if (!keep) hiddenLocalAssumptionCount++;
        return keep && (!focusSet || focusSet.has(n.id));
      }
      if (focusSet && !focusSet.has(n.id)) return false;
      return true;
    }).map(n => Object.assign({}, n));

    let candIds = new Set(candidates.map(n => n.id));
    let candEdges = rawEdges.filter(e => candIds.has(e.source) && candIds.has(e.target));

    const deg = new Map();
    candEdges.forEach(e => {
      if (e.source === e.target) return;
      deg.set(e.source, (deg.get(e.source) || 0) + 1);
      deg.set(e.target, (deg.get(e.target) || 0) + 1);
    });

    const hiddenUnlinked = [];
    if (!graphShowUnlinked && !hasFocus) {
      candidates = candidates.filter(n => {
        if (n.kind === "assessment" && (deg.get(n.id) || 0) === 0 && !seedIds.has(n.id)) {
          hiddenUnlinked.push(n);
          return false;
        }
        return true;
      });
    }
    hiddenUnlinked.sort((a, b) => String(a.id).localeCompare(String(b.id)));

    const nodes = candidates;
    const nodeIds = new Set(nodes.map(n => n.id));
    const edges = rawEdges.filter(e => nodeIds.has(e.source) && nodeIds.has(e.target));
    const nodeById = new Map(nodes.map(n => [n.id, n]));

    // Topological longest-path layer assignment (left -> right impact flow)
    const layer = new Map();
    const hasSources = nodes.some(n => n.kind === "source_group");
    const baseLayer = hasSources ? 1 : 0;
    nodes.forEach(n => {
      layer.set(n.id, n.kind === "source_group" ? 0 : baseLayer);
    });
    const maxIters = Math.max(1, nodes.length);
    for (let iter = 0; iter < maxIters; iter++) {
      let changed = false;
      for (const e of edges) {
        const u = nodeById.get(e.source), v = nodeById.get(e.target);
        if (!u || !v || u.kind === "source_group" || v.kind === "source_group") continue;
        if (u.id === v.id) continue;
        const lu = layer.get(u.id), lv = layer.get(v.id);
        if (lv < lu + 1 && lu + 1 <= maxIters) {
          layer.set(v.id, lu + 1);
          changed = true;
        }
      }
      if (!changed) break;
    }

    const cols = new Map();
    nodes.forEach(n => {
      const l = layer.get(n.id) || 0;
      if (!cols.has(l)) cols.set(l, []);
      cols.get(l).push(n);
    });
    const usedLayers = Array.from(cols.keys()).sort((a, b) => a - b);

    // Connected components (excluding source hubs) for visual banding
    const undir = new Map();
    nodes.forEach(n => undir.set(n.id, []));
    edges.forEach(e => {
      const u = nodeById.get(e.source), v = nodeById.get(e.target);
      if (!u || !v || u.kind === "source_group" || v.kind === "source_group" || u.id === v.id) return;
      undir.get(u.id).push(v.id);
      undir.get(v.id).push(u.id);
    });
    const compList = [];
    const seenC = new Set();
    nodes.forEach(n => {
      if (seenC.has(n.id)) return;
      const comp = [];
      const stack = [n.id];
      seenC.add(n.id);
      while (stack.length) {
        const cur = stack.pop();
        comp.push(cur);
        (undir.get(cur) || []).forEach(nb => {
          if (!seenC.has(nb)) { seenC.add(nb); stack.push(nb); }
        });
      }
      comp.sort();
      compList.push(comp);
    });
    compList.sort((a, b) => b.length - a.length || a[0].localeCompare(b[0]));
    const compIdx = new Map();
    compList.forEach((comp, i) => comp.forEach(id => compIdx.set(id, i)));

    // Initial ordering per column
    usedLayers.forEach((l, idx) => {
      cols.get(l).sort((a, b) => (compIdx.get(a.id) - compIdx.get(b.id)) || String(a.id).localeCompare(String(b.id)));
      cols.get(l).forEach((n, row) => { n._colIdx = idx; n._ord = row; });
    });

    // Two barycenter sweeps to reduce crossings
    const inNbs = new Map(), outNbs = new Map();
    nodes.forEach(n => { inNbs.set(n.id, []); outNbs.set(n.id, []); });
    edges.forEach(e => {
      const u = nodeById.get(e.source), v = nodeById.get(e.target);
      if (!u || !v || u._colIdx === v._colIdx) return;
      if (u._colIdx < v._colIdx) { inNbs.get(v.id).push(u); outNbs.get(u.id).push(v); }
      else { outNbs.get(v.id).push(u); inNbs.get(u.id).push(v); }
    });
    for (let sweep = 0; sweep < 2; sweep++) {
      for (let ci = 1; ci < usedLayers.length; ci++) {
        const list = cols.get(usedLayers[ci]);
        list.forEach(n => {
          const nbs = inNbs.get(n.id) || [];
          n._bc = nbs.length ? (nbs.reduce((s, x) => s + x._ord, 0) / nbs.length) : n._ord;
        });
        list.sort((a, b) => (a._bc - b._bc) || (compIdx.get(a.id) - compIdx.get(b.id)) || String(a.id).localeCompare(String(b.id)));
        list.forEach((n, r) => { n._ord = r; });
      }
      for (let ci = usedLayers.length - 2; ci >= 0; ci--) {
        const list = cols.get(usedLayers[ci]);
        list.forEach(n => {
          const nbs = outNbs.get(n.id) || [];
          n._bc = nbs.length ? (nbs.reduce((s, x) => s + x._ord, 0) / nbs.length) : n._ord;
        });
        list.sort((a, b) => (a._bc - b._bc) || (compIdx.get(a.id) - compIdx.get(b.id)) || String(a.id).localeCompare(String(b.id)));
        list.forEach((n, r) => { n._ord = r; });
      }
    }

    const colStep = 315;
    const nodeW = 228;
    const nodeH = 66;
    const rowStep = 86;
    const topPad = 48;
    const bottomPad = 24;
    const maxRows = Math.max(1, ...usedLayers.map(l => cols.get(l).length));
    const canvasH = Math.max(300, topPad + bottomPad + maxRows * rowStep);

    const nonSrcLayers = usedLayers.filter(l => cols.get(l).some(n => n.kind !== "source_group"));
    const colHeaders = [];
    usedLayers.forEach((l, idx) => {
      const list = cols.get(l);
      const x = 136 + idx * colStep;
      const step = Math.max(rowStep, (canvasH - topPad - bottomPad) / Math.max(list.length, 1));
      const usableH = canvasH - topPad - bottomPad;
      const startY = list.length > 1 ? topPad + (usableH - step * (list.length - 1)) / 2 : topPad + usableH / 2;
      list.forEach((item, i) => {
        item.x = x;
        item.y = Math.round(startY + i * step);
        item._colIdx = idx;
      });
      const allSrc = list.every(n => n.kind === "source_group");
      const allAsm = list.every(n => n.kind === "assumption");
      const nsPos = nonSrcLayers.indexOf(l);
      let label = "Assessments";
      if (allSrc) label = list.some(n => n.is_shared) ? "Shared Sources" : "Source Hub";
      else if (allAsm) label = graphShowAllAssumptions ? "Assumptions" : "Shared Assumptions";
      else if (nonSrcLayers.length === 1) label = "Assessments";
      else if (nsPos === 0) label = "Upstream / Roots";
      else if (nsPos === nonSrcLayers.length - 1) label = "Downstream";
      else label = "Intermediate";
      colHeaders.push({ colIdx: idx, x, label });
    });

    return {
      nodes, edges, colHeaders,
      width: Math.max(760, usedLayers.length * colStep + 60),
      height: canvasH,
      nodeW, nodeH,
      hiddenUnlinked,
      hiddenLocalAssumptionCount,
      sharedSourceCount,
      totalSourceCount: allSrcHubs.length
    };
  }

  function populateGraphSuggestions() {
    const dl = document.getElementById("blastSuggestions");
    const inp = document.getElementById("blastInput");
    const nodes = (workspace.graph && workspace.graph.nodes) || [];
    if (dl) {
      const seen = new Set();
      const opts = [];
      const add = (val, desc) => {
        if (!val || seen.has(val)) return;
        seen.add(val);
        opts.push(`<option value="${esc(val)}">${esc(desc || "")}</option>`);
      };
      nodes.filter(n => n.kind === "assumption" && n.is_shared).forEach(n => add(n.id, n.statement || "Shared assumption"));
      nodes.filter(n => n.kind === "assessment" && n.is_active).forEach(n => add(n.assessment_id, n.full_title || n.sub || ""));
      nodes.filter(n => n.kind === "source_group" && n.is_shared).forEach(n => add(n.id, n.sub || "Shared source hub"));
      dl.innerHTML = opts.slice(0, 60).join("");
    }
    if (inp) {
      const sample = nodes.find(n => n.kind === "assumption" && n.is_shared)
        || nodes.find(n => n.kind === "assessment" && n.is_active);
      inp.placeholder = sample
        ? `e.g. ${sample.kind === "assessment" ? sample.assessment_id : sample.id} or grp:source`
        : "Assessment ID, #A# anchor, or grp:source";
    }
  }

  function renderGraph() {
    const svg = document.getElementById("graphSvg");
    const wrap = document.getElementById("graphWrap");
    const metaEl = document.getElementById("graphMeta");
    const emptyEl = document.getElementById("graphEmptyNote");
    const trayEl = document.getElementById("graphStandaloneTray");
    if (!svg) return;

    populateGraphSuggestions();

    const rawG = workspace.graph || { nodes: [], edges: [] };
    const traceTarget = activeBlast ? activeBlast.target : null;
    const neighborhood = computeNeighborhood(rawG, traceTarget, activeGraphNodeId);
    const hasSelection = Boolean(activeBlast || activeGraphNodeId);
    if (!hasSelection && graphFocusSelected) graphFocusSelected = false;

    const g = layoutGraphClient(rawG, neighborhood);

    const chkActive = document.getElementById("gActiveOnly");
    const chkSrc = document.getElementById("gShowSources");
    const chkUnlinked = document.getElementById("gShowUnlinked");
    const chkAllAssump = document.getElementById("gShowAllAssumptions");
    const chkFocus = document.getElementById("gFocusSelected");
    if (chkActive) chkActive.checked = graphActiveOnly;
    if (chkSrc) chkSrc.checked = graphShowSources;
    if (chkUnlinked) chkUnlinked.checked = graphShowUnlinked;
    if (chkAllAssump) chkAllAssump.checked = graphShowAllAssumptions;
    if (chkFocus) {
      chkFocus.checked = graphFocusSelected;
      chkFocus.disabled = !hasSelection;
    }

    if (emptyEl) {
      if (BOOT.is_single_file) {
        emptyEl.textContent = "This is a single-file export; dependency graphs require exporting a workspace directory.";
        emptyEl.classList.remove("hidden");
      } else if (!g.nodes.length) {
        if (g.hiddenUnlinked.length) {
          emptyEl.innerHTML = `No cross-assessment links found yet. ${g.hiddenUnlinked.length} standalone assessment(s) are listed below, or <button type="button" class="secondary small" data-action="graph-show-unlinked">show them on the canvas</button>.`;
        } else {
          emptyEl.textContent = "No matching assessments to display. Try relaxing the graph filters above.";
        }
        emptyEl.classList.remove("hidden");
      } else {
        emptyEl.classList.add("hidden");
      }
    }

    if (metaEl) {
      const hiddenBits = [];
      if (g.hiddenUnlinked.length) hiddenBits.push(`${g.hiddenUnlinked.length} standalone hidden`);
      if (g.hiddenLocalAssumptionCount) hiddenBits.push(`${g.hiddenLocalAssumptionCount} local assumptions hidden`);
      if (!graphShowSources && g.sharedSourceCount) hiddenBits.push(`${g.sharedSourceCount} shared source hubs off`);
      metaEl.textContent = `${g.nodes.length} shown \u00b7 ${g.edges.length} links` + (hiddenBits.length ? ` (${hiddenBits.join(" \u00b7 ")})` : "");
    }

    if (trayEl) {
      if (g.hiddenUnlinked.length && !BOOT.is_single_file) {
        trayEl.classList.remove("hidden");
        const chips = g.hiddenUnlinked.map(n => {
          const title = n.full_title || n.sub || "";
          return `<span class="pill" style="gap:6px; padding:3px 8px;">
            <button type="button" class="ghost mono small" style="padding:0; font-weight:600; color:var(--fg);" data-action="graph-quick-trace" data-target="${esc(n.assessment_id)}" data-node-id="${esc(n.id)}" title="${esc(title)}">${esc(n.label)}</button>
            <button type="button" class="ghost small" style="padding:0; color:var(--primary-text);" data-action="select-asm" data-aid="${esc(n.assessment_id)}" data-ver="${Number(n.version || 1)}" title="Open in Review">Open &rarr;</button>
          </span>`;
        }).join("");
        trayEl.innerHTML = `<details class="inline-more"><summary>Standalone assessments with no cross-links (${g.hiddenUnlinked.length})</summary><div class="inline-more-body"><div class="graph-chips">${chips}</div></div></details>`;
      } else {
        trayEl.classList.add("hidden");
        trayEl.innerHTML = "";
      }
    }

    svg.setAttribute("viewBox", `0 0 ${g.width} ${g.height}`);
    if (graphZoomMode === "100") {
      svg.style.width = `${g.width}px`;
      svg.style.minWidth = `${g.width}px`;
    } else {
      svg.style.width = "100%";
      svg.style.minWidth = g.nodes.length ? "680px" : "320px";
    }
    document.querySelectorAll('[data-action="graph-zoom"]').forEach(zb => {
      const activeZoom = (zb.dataset.zoom === "100" ? "100" : "fit") === graphZoomMode;
      zb.className = activeZoom ? "primary small" : "secondary small";
      zb.setAttribute("aria-pressed", activeZoom ? "true" : "false");
    });

    const byId = new Map(g.nodes.map(n => [n.id, n]));
    const seedIds = neighborhood.seedIds;
    const downIds = neighborhood.downstreamIds;
    const upIds = neighborhood.upstreamIds;
    const hasHl = hasSelection && (seedIds.size > 0 || downIds.size > 0 || upIds.size > 0);
    const hw = g.nodeW / 2;
    const hh = g.nodeH / 2;

    let out = `<title>Assessment dependency and impact graph</title><defs>` +
      `<marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="var(--muted)" /></marker>` +
      `<marker id="arrPri" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" /></marker>` +
      `<marker id="arrUp" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="var(--chart-1)" /></marker>` +
      `</defs>`;

    // Column headers strip
    (g.colHeaders || []).forEach(ch => {
      out += `<g opacity="0.9">
        <line x1="${ch.x}" y1="30" x2="${ch.x}" y2="${g.height - 10}" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 4" opacity="0.55" />
        <rect x="${ch.x - 76}" y="8" width="152" height="20" rx="10" fill="var(--card)" stroke="var(--border)" stroke-width="1" />
        <text x="${ch.x}" y="22" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-weight="700">${esc(ch.label.toUpperCase())}</text>
      </g>`;
    });

    g.edges.forEach(e => {
      const a = byId.get(e.source), b = byId.get(e.target);
      if (!a || !b) return;
      const isDown = hasHl && downIds.has(e.source) && downIds.has(e.target);
      const isUp = hasHl && !isDown && (upIds.has(e.source) || seedIds.has(e.source)) && (upIds.has(e.target) || seedIds.has(e.target));
      const op = hasHl ? (isDown ? "1" : isUp ? "0.95" : "0.13") : "0.78";
      const stroke = isDown ? "var(--primary)" : isUp ? "var(--chart-1)" : "var(--muted)";
      const marker = isDown ? "url(#arrPri)" : isUp ? "url(#arrUp)" : "url(#arr)";
      const sw = isDown ? 2.4 : isUp ? 2.0 : 1.35;
      let pathD = "";
      let lx = 0, ly = 0;
      const colSpan = Math.abs((b._colIdx || 0) - (a._colIdx || 0));
      if (a.x === b.x) {
        const arc = 48;
        const xStart = a.x + hw;
        pathD = `M ${xStart} ${a.y} C ${xStart + arc} ${a.y}, ${xStart + arc} ${b.y}, ${xStart + 2} ${b.y}`;
        lx = xStart + arc * 0.72;
        ly = (a.y + b.y) / 2;
      } else {
        const dir = b.x > a.x ? 1 : -1;
        const x1 = a.x + dir * hw;
        const x2 = b.x - dir * (hw + 2);
        const yCurve = colSpan > 1 ? ((a.y + b.y) / 2 - 42) : ((a.y + b.y) / 2);
        const cx1 = x1 + (x2 - x1) * 0.35;
        const cx2 = x1 + (x2 - x1) * 0.65;
        pathD = `M ${x1} ${a.y} C ${cx1} ${colSpan > 1 ? yCurve : a.y}, ${cx2} ${colSpan > 1 ? yCurve : b.y}, ${x2} ${b.y}`;
        lx = (x1 + x2) / 2;
        ly = colSpan > 1 ? yCurve + 4 : ((a.y + b.y) / 2 - 6);
      }
      const rawLbl = EDGE_IMPACT_LABEL[e.rel] || e.label || e.rel;
      const lbl = trunc(rawLbl, 18);
      const lw = Math.max(36, lbl.length * 6.8 + 10);
      const edgeTitle = [rawLbl, e.rel !== rawLbl ? `(${e.rel})` : "", e.note].filter(Boolean).join(" - ");
      const txtColor = isDown ? "var(--primary-text)" : isUp ? "var(--chart-1)" : "var(--muted)";
      out += `<g opacity="${op}"><title>${esc(edgeTitle)}</title>
        <path d="${pathD}" fill="none" stroke="${stroke}" stroke-width="${sw}" marker-end="${marker}" />
        <rect x="${lx - lw / 2}" y="${ly - 9}" width="${lw}" height="15" rx="4" fill="var(--bg)" opacity="0.94" />
        <text x="${lx}" y="${ly + 2}" text-anchor="middle" fill="${txtColor}" font-size="11">${esc(lbl)}</text>
      </g>`;
    });

    g.nodes.forEach(n => {
      const isSeed = hasHl && seedIds.has(n.id);
      const isDown = hasHl && downIds.has(n.id);
      const isUp = hasHl && !isDown && upIds.has(n.id);
      const baseStroke = n.kind === "assumption" ? "var(--chart-3)" : n.kind === "source_group" ? "var(--chart-1)" : n.kind === "external" ? "var(--muted)" : statusColor(n.status);
      const stroke = (isSeed || isDown) ? "var(--primary)" : isUp ? "var(--chart-1)" : baseStroke;
      const op = hasHl ? ((isSeed || isDown || isUp) ? "1" : "0.22") : "1";
      const rx = n.kind === "assessment" ? 8 : 18;
      let dash = "";
      let dbl = false;
      if (n.kind === "assessment") {
        if (["ai-candidate", "in-review", "needs-review"].includes(n.status)) dash = 'stroke-dasharray="6 3"';
        else if (["collection-gap", "rejected", "retracted"].includes(n.status)) dbl = true;
      }
      const clickTarget = n.kind === "assessment" ? `${n.assessment_id}` : n.id;
      const leftX = n.x - hw + 11;
      const rightX = n.x + hw - 11;
      let line1 = trunc(n.label, 22);
      let line1Right = "";
      let line2 = trunc(n.sub || "", 32);
      let line3 = "";
      if (n.kind === "assessment") {
        line1Right = n.tier ? `T${n.tier}` : "";
        line2 = trunc(n.full_title || n.sub || "", 32);
        const bits = [plainStatus(n.status)];
        if (typeof n.unique_source_count === "number") bits.push(`${n.unique_source_count} src`);
        if (n.kac_count) bits.push(`${n.kac_count} KAC`);
        line3 = trunc(bits.join(" \u00b7 "), 36);
      } else if (n.kind === "assumption") {
        line1Right = n.fragility && n.fragility !== "unknown" ? String(n.fragility).toUpperCase() : "";
        line2 = trunc(n.statement || n.sub || "", 32);
        const depTxt = n.referenced_by_count ? `${n.referenced_by_count} dep` : "local";
        line3 = trunc(`${n.status || "unverified"} \u00b7 ${depTxt}`, 36);
      } else if (n.kind === "source_group") {
        line1 = trunc(n.label, 28);
        line2 = n.sub || "Source publisher hub";
        line3 = n.is_shared ? "Shared source hub" : "Single-assessment source";
      } else {
        line3 = n.sub || "external";
      }
      const fullTitle = `${n.label}${(n.full_title || n.statement || n.sub) ? " - " + (n.full_title || n.statement || n.sub) : ""}${n.status ? " [" + plainStatus(n.status) + "]" : ""}`;
      out += `<g class="node-g${isSeed ? " is-seed" : ""}" role="button" tabindex="0" aria-label="${esc(fullTitle)}" opacity="${op}" data-action="graph-node" data-target="${esc(clickTarget)}" data-node-id="${esc(n.id)}" data-kind="${esc(n.kind)}" data-aid="${esc(n.assessment_id || "")}" data-ver="${Number(n.version || 0)}">
        <title>${esc(fullTitle)}</title>
        <rect x="${n.x - hw}" y="${n.y - hh}" width="${g.nodeW}" height="${g.nodeH}" rx="${rx}" fill="var(--card)" stroke="${stroke}" stroke-width="${isSeed ? 3.0 : (isDown || isUp) ? 2.4 : 1.7}" ${dash} />
        ${dbl ? `<rect x="${n.x - hw + 3.5}" y="${n.y - hh + 3.5}" width="${g.nodeW - 7}" height="${g.nodeH - 7}" rx="${Math.max(4, rx - 2)}" fill="none" stroke="${stroke}" stroke-width="1" opacity="0.65" />` : ""}
        <text x="${leftX}" y="${n.y - 12}" text-anchor="start" fill="var(--fg)" font-weight="600" font-size="11.5" class="mono">${esc(line1)}</text>
        ${line1Right ? `<text x="${rightX}" y="${n.y - 12}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-weight="700">${esc(line1Right)}</text>` : ""}
        <text x="${leftX}" y="${n.y + 5}" text-anchor="start" fill="var(--fg)" font-size="11">${esc(line2)}</text>
        <text x="${leftX}" y="${n.y + 21}" text-anchor="start" fill="var(--muted)" font-size="10.5">${esc(line3)}</text>
      </g>`;
    });

    svg.innerHTML = out;
    if (wrap && !hasHl && graphZoomMode === "fit") wrap.scrollLeft = 0;
  }

  async function onNodeClick(target, nodeId) {
    activeGraphNodeId = nodeId || null;
    document.getElementById("blastInput").value = target;
    await runBlast(target);
  }

  function renderBlastPanel() {
    const p = document.getElementById("blastPanel");
    if (!p) return;
    const rawG = workspace.graph || { nodes: [], edges: [] };
    const nodes = rawG.nodes || [];
    const nodeById = new Map(nodes.map(n => [n.id, n]));
    const itemsByAid = new Map();
    (workspace.items || []).forEach(i => {
      if (!INACTIVE_STATUSES.has(i.status) && !itemsByAid.has(i.assessment_id)) itemsByAid.set(i.assessment_id, i);
    });

    if (!activeBlast && !activeGraphNodeId) {
      const quickChips = [];
      const sharedAssumps = nodes.filter(n => n.kind === "assumption" && n.is_shared).slice(0, 3);
      sharedAssumps.forEach(n => quickChips.push({ target: n.id, nodeId: n.id, label: n.id, kind: "Shared assumption" }));
      const connectedAsms = [];
      (rawG.edges || []).forEach(e => {
        const s = nodeById.get(e.source);
        if (s && s.kind === "assessment" && s.is_active && e.rel !== "has_assumption" && e.rel !== "source_group") {
          if (!connectedAsms.some(x => x.id === s.id)) connectedAsms.push(s);
        }
      });
      connectedAsms.slice(0, 3).forEach(n => quickChips.push({ target: n.assessment_id, nodeId: n.id, label: n.assessment_id, kind: "Upstream assessment" }));
      nodes.filter(n => n.kind === "source_group" && n.is_shared).slice(0, 2).forEach(n => {
        quickChips.push({ target: n.id, nodeId: n.id, label: n.id, kind: "Shared source" });
      });
      const chipsHtml = quickChips.length
        ? `<div class="muted small" style="margin-top:8px;">Try inspecting:</div><div class="graph-chips">` +
          quickChips.map(c => `<button type="button" class="secondary small mono" data-action="graph-quick-trace" data-target="${esc(c.target)}" data-node-id="${esc(c.nodeId)}" title="${esc(c.kind)}">${esc(c.label)}</button>`).join("") + `</div>`
        : "";
      p.innerHTML = `<div class="muted">Click any node above (or enter an ID / URI / <span class="mono">grp:source</span> in Trace) to inspect its full details, what it relies on (upstream), and what depends on it (downstream).</div>${chipsHtml}`;
      return;
    }

    const target = activeBlast ? activeBlast.target : (activeGraphNodeId || "");
    const selectedNode = (activeGraphNodeId && nodeById.get(activeGraphNodeId)) || null;
    const neighborhood = computeNeighborhood(rawG, target, activeGraphNodeId);

    // Header & details for selected node
    let headerPills = `<span class="pill mono">${esc(target)}</span>`;
    let detailHtml = "";
    let openBtnHtml = "";
    if (selectedNode) {
      if (selectedNode.kind === "assessment") {
        headerPills = `<span class="pill pri">Assessment</span> <span class="pill mono">${esc(selectedNode.label)}</span>` +
          (selectedNode.status ? ` <span class="pill">${esc(plainStatus(selectedNode.status))}</span>` : "") +
          (selectedNode.tier ? ` <span class="pill">Tier ${Number(selectedNode.tier)}</span>` : "");
        if (selectedNode.full_title) detailHtml += `<div style="margin-top:6px; font-weight:600;">${esc(selectedNode.full_title)}</div>`;
        if (selectedNode.kac_count) {
          detailHtml += `<div class="muted small" style="margin-top:3px;">${selectedNode.kac_count} local KAC assumption(s)${selectedNode.high_risk_kac_count ? ` (${selectedNode.high_risk_kac_count} high risk)` : ""}</div>`;
        }
        openBtnHtml = `<button type="button" class="primary small" data-action="select-asm" data-aid="${esc(selectedNode.assessment_id)}" data-ver="${Number(selectedNode.version || 1)}">Open in Review &rarr;</button>`;
      } else if (selectedNode.kind === "assumption") {
        const frag = String(selectedNode.fragility || "unknown");
        headerPills = `<span class="pill" style="border-color:var(--chart-3); color:var(--chart-3);">Assumption</span> <span class="pill mono">${esc(selectedNode.id)}</span>` +
          (frag !== "unknown" ? ` <span class="pill${frag === "high" ? " warn" : ""}">${esc(frag)} risk</span>` : "") +
          ` <span class="pill">${esc(selectedNode.status || "unverified")}</span>`;
        detailHtml += selectedNode.statement
          ? `<div style="margin-top:6px;">${esc(selectedNode.statement)}</div>`
          : `<div class="muted small" style="margin-top:6px;">No local assumption statement recorded on this anchor.</div>`;
        if (selectedNode.impact_if_wrong) {
          detailHtml += `<div class="muted small" style="margin-top:4px;"><em>If wrong:</em> ${esc(selectedNode.impact_if_wrong)}</div>`;
        }
        const parentNode = selectedNode.parent_id ? nodeById.get(selectedNode.parent_id) : null;
        if (parentNode && parentNode.kind === "assessment") {
          openBtnHtml = `<button type="button" class="primary small" data-action="select-asm" data-aid="${esc(parentNode.assessment_id)}" data-ver="${Number(parentNode.version || 1)}">Open parent ${esc(parentNode.assessment_id)} &rarr;</button>`;
        }
      } else if (selectedNode.kind === "source_group") {
        headerPills = `<span class="pill" style="border-color:var(--chart-1); color:var(--chart-1);">Source Hub</span> <span class="pill mono">${esc(selectedNode.id)}</span>`;
        detailHtml += `<div class="muted small" style="margin-top:6px;">${esc(selectedNode.sub || "Source publisher hub")}</div>`;
      } else {
        headerPills = `<span class="pill">External</span> <span class="pill mono">${esc(selectedNode.label)}</span>`;
      }
    }

    const focusBtnHtml = `<button type="button" class="${graphFocusSelected ? "primary" : "secondary"} small" data-action="graph-toggle-focus">${graphFocusSelected ? "Show full graph" : "Focus this chain"}</button>`;
    const canFlag = BOOT.mode === "live" && !BOOT.read_only && activeBlast && (activeBlast.impacted_count || 0) > 0;
    const flagBar = canFlag
      ? `<div class="row" style="gap:6px; margin-top:10px;"><input id="flagReasonInput" type="text" aria-label="Reason for flagging impacted assessments" placeholder="Optional reason for flagging needs-review" style="flex:1; min-width:200px;" /><button type="button" class="warn small" data-action="flag-blast">Flag ${Number(activeBlast.impacted_count)} affected as needs re-check</button></div>` : "";

    // Upstream column
    const upEntries = neighborhood.upstreamDirect || [];
    const upHtml = upEntries.length
      ? `<div style="display:flex; flex-direction:column; gap:6px; margin-top:6px;">` + upEntries.map(u => {
          const un = u.node;
          const relLbl = EDGE_IMPACT_LABEL[u.rel] || u.rel;
          const titleTxt = un.full_title || un.statement || un.sub || "";
          const inspectTarget = un.kind === "assessment" ? un.assessment_id : un.id;
          const openAid = un.kind === "assessment" ? un.assessment_id : (un.parent_id && nodeById.get(un.parent_id) ? nodeById.get(un.parent_id).assessment_id : null);
          const openVer = un.kind === "assessment" ? un.version : (un.parent_id && nodeById.get(un.parent_id) ? nodeById.get(un.parent_id).version : null);
          return `<div class="subbox inspector-item small">
            <div class="between" style="gap:6px;">
              <span><strong class="mono">${esc(un.label)}</strong> <span class="muted">(${esc(relLbl)})</span></span>
              <span class="row" style="gap:4px;">
                <button type="button" class="ghost small" style="padding:1px 6px;" data-action="graph-quick-trace" data-target="${esc(inspectTarget)}" data-node-id="${esc(un.id)}">Inspect</button>
                ${openAid && openVer ? `<button type="button" class="secondary small" style="padding:1px 6px;" data-action="select-asm" data-aid="${esc(openAid)}" data-ver="${Number(openVer)}">Open &rarr;</button>` : ""}
              </span>
            </div>
            ${titleTxt ? `<div class="muted">${esc(trunc(titleTxt, 90))}</div>` : ""}
          </div>`;
        }).join("") + `</div>`
      : `<div class="muted small" style="margin-top:6px;">No upstream dependencies recorded for this item.</div>`;

    // Downstream column
    const directEntries = activeBlast ? Object.entries(activeBlast.direct || {}) : [];
    const transEntries = activeBlast ? Object.entries(activeBlast.transitive || {}) : [];
    const renderDownList = (entries, heading) => {
      if (!entries.length) return "";
      return `<div style="margin-top:6px;"><div class="muted small" style="font-weight:700; margin-bottom:4px;">${esc(heading)} (${entries.length})</div><div style="display:flex; flex-direction:column; gap:6px;">` +
        entries.map(([aid, whyList]) => {
          const recItem = itemsByAid.get(aid);
          const asmNode = nodes.find(n => n.kind === "assessment" && n.assessment_id === aid && n.is_active);
          const titleTxt = asmNode ? (asmNode.full_title || asmNode.sub || "") : (recItem ? (recItem.question || "") : "");
          return `<div class="subbox inspector-item small">
            <div class="between" style="gap:6px;">
              <strong class="mono">${esc(aid)}</strong>
              <span class="row" style="gap:4px;">
                <button type="button" class="ghost small" style="padding:1px 6px;" data-action="graph-quick-trace" data-target="${esc(aid)}" data-node-id="${esc(asmNode ? asmNode.id : "")}">Inspect</button>
                ${recItem ? `<button type="button" class="secondary small" style="padding:1px 6px;" data-action="select-asm" data-aid="${esc(aid)}" data-ver="${Number(recItem.version)}">Open &rarr;</button>` : ""}
              </span>
            </div>
            ${titleTxt ? `<div class="muted">${esc(trunc(titleTxt, 90))}</div>` : ""}
            <div class="muted mono" style="font-size:11px;">${esc(whyList.join("; "))}</div>
          </div>`;
        }).join("") + `</div></div>`;
    };
    const downHtml = (directEntries.length || transEntries.length)
      ? renderDownList(directEntries, "Direct dependents") + renderDownList(transEntries, "Transitive dependents")
      : `<div class="muted small" style="margin-top:6px;">No active downstream assessments depend on this item.</div>`;

    const impactedCnt = activeBlast ? Number(activeBlast.impacted_count || 0) : 0;
    p.innerHTML = `<div class="between" style="border-bottom:1px solid var(--border); padding-bottom:10px; align-items:flex-start;">
      <div style="flex:1; min-width:220px;">
        <div class="row" style="gap:6px;">${headerPills}</div>
        ${detailHtml}
      </div>
      <div class="row" style="gap:6px;">${focusBtnHtml}${openBtnHtml}</div>
    </div>${flagBar}
    <div class="grid2 inspector-grid">
      <div>
        <div class="step-kicker" style="color:var(--chart-1);">Relies on (Upstream) &middot; ${upEntries.length}</div>
        ${upHtml}
      </div>
      <div>
        <div class="step-kicker" style="color:var(--primary-text);">Affected if this changes (Downstream) &middot; ${impactedCnt}</div>
        ${downHtml}
      </div>
    </div>`;
  }

  async function flagBlastImpacted() {
    if (!activeBlast) return;
    const reasonEl = document.getElementById("flagReasonInput");
    const reason = reasonEl ? reasonEl.value.trim() : "";
    const body = { target: activeBlast.target, reviewer: savedReviewer() };
    if (reason) body.reason = reason;
    const res = await apiPost("/api/blast-radius/flag", body);
    if (!res.ok) { toast(res.data.error || "Flag failed.", true); return; }
    toast(`Flagged ${(res.data.flagged_needs_review || []).join(", ") || "none"} as needs re-check.`);
    await refreshWorkspace(false);
    await runBlast(activeBlast.target);
  }

  function copyBriefMarkdown() {
    if (!activePayload) return;
    copyStr(activePayload.markdown || "", "Copied Stakeholder Brief Markdown.");
  }

  // ---- DELEGATED EVENT DISPATCH (zero inline on*= attributes!) ----
  document.addEventListener("click", ev => {
    const el = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("[data-action]") : null;
    if (!el) return;
    const act = el.dataset.action;
    if (act === "modal-backdrop") {
      if (ev.target === el) closeModal();
      return;
    }
    if (act === "close-modal") { closeModal(); return; }
    if (act === "toggle-queue") { toggleQueue(); return; }
    if (act === "toggle-more") { toggleMoreMenu(ev); return; }
    if (act === "menu") { menuAction(el.dataset.menuAct, el.dataset.menuArg); return; }
    if (act === "tab") { switchTab(el.dataset.tab); return; }
    if (act === "toggle-filters") {
      const box = document.getElementById("extraFilters");
      const open = box.classList.toggle("hidden") === false;
      el.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }
    if (act === "reset-filters") { resetAllFilters(); return; }
    if (act === "select-asm") { selectAssessment(el.dataset.aid, Number(el.dataset.ver)); return; }
    if (act === "jump-ev") { jumpToEvidence(el.dataset.ev); return; }
    if (act === "toggle-ev-chip") { toggleEv(el.dataset.ev, null); return; }
    if (act === "toggle-kac-chip") { toggleKac(el.dataset.kac, null); return; }
    if (act === "clear-ev-checks") {
      if (!activePayload) return;
      getState(activePayload.meta).verifiedEv.clear();
      const y = window.scrollY;
      renderWorkbench();
      window.scrollTo({ top: y, behavior: "auto" });
      return;
    }
    if (act === "open-drawer-jump") {
      if (!activePayload) return;
      const did = el.dataset.drawer;
      const st = getState(activePayload.meta);
      st.openDrawers.add(did);
      st.openDrawers.delete(`closed:${did}`);
      const drw = document.getElementById(did);
      if (drw) {
        drw.open = true;
        drw.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
      }
      return;
    }
    if (act === "jump-chk") {
      const k = el.dataset.chk;
      const targetEl =
        k === "ev" ? (document.getElementById("weighInVerifyEv") || document.getElementById("evCountPill")) :
        k === "kac" ? document.getElementById("weighInVerifyKac") :
        k === "alt" ? (document.getElementById("revAltInput") || document.getElementById("blindAltInput")) :
        k === "rat" ? document.getElementById("revRatInput") :
        k === "choice" ? (document.querySelector(".opt-list") || document.getElementById("blindFreeInput")) :
        k === "rate" ? document.getElementById("blindPhiaSel") : null;
      if (targetEl) {
        targetEl.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
        if (["INPUT", "SELECT", "TEXTAREA"].includes(targetEl.tagName)) {
          try { targetEl.focus({ preventScroll: true }); } catch (_) {}
        }
      }
      return;
    }
    if (act === "open-snap") { openSnapshot(el.dataset.ev, false); return; }
    if (act === "expand-ev") {
      if (!activePayload) return;
      getState(activePayload.meta).showAllEvidence = true;
      const y = window.scrollY;
      renderWorkbench();
      window.scrollTo({ top: y, behavior: "auto" });
      return;
    }
    if (act === "start-blind") { startBlindReview(); return; }
    if (act === "complete-s1") {
      if (el.dataset.ready !== "1") { toast("Complete the Step 1 checklist items on the left first.", true); return; }
      completeStage1();
      return;
    }
    if (act === "blind-choice") { selectBlindChoice(el.dataset.opt); return; }
    if (act === "open-weigh-in") { openWeighIn(el.dataset.dec, el.dataset.prefill === "1"); return; }
    if (act === "close-weigh-in") {
      if (!activePayload) return;
      getState(activePayload.meta).weighInOpen = false;
      confirmRetractKey = null;
      renderWorkbench();
      return;
    }
    if (act === "set-dec") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      st.decision = el.dataset.dec;
      st.autoSwitchedAmend = false;
      confirmRetractKey = null;
      const y = window.scrollY;
      renderWorkbench();
      window.scrollTo({ top: y, behavior: "auto" });
      restoreFocusByKey(`disp-${el.dataset.dec}`);
      return;
    }
    if (act === "submit-review") {
      if (el.getAttribute("aria-disabled") === "true") {
        toast("Complete the required review checklist items (source, high-risk KAC if strict, rationale).", true);
        return;
      }
      submitLiveReview();
      return;
    }
    if (act === "reload-keep-draft") { reloadKeepDraft(); return; }
    if (act === "reset-ach") { resetAchOverrides(); return; }
    if (act === "reset-kac") { resetKacOverrides(); return; }
    if (act === "copy-cli") { copyCli(); return; }
    if (act === "copy-stamp-cli") {
      if (!activePayload) return;
      copyStr(buildStampCliCommand(activePayload.meta, getState(activePayload.meta)), "Copied stamp-provenance CLI command.");
      return;
    }
    if (act === "copy-clear-cli") {
      if (!activePayload) return;
      const q = v => quoteArg(v, shellKind);
      copyStr(`python scripts/cti_assess.py stamp-provenance ${q(activePayload.meta.path)} --clear-model --no-env`, "Copied clear-model CLI command.");
      return;
    }
    if (act === "toggle-prov-edit") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      st.provEditOpen = !st.provEditOpen;
      st.openDrawers.add("drawer-provenance");
      st.openDrawers.delete("closed:drawer-provenance");
      renderWorkbench();
      return;
    }
    if (act === "save-prov") { submitStampProvenance(); return; }
    if (act === "clear-prov") { clearModelProvenance(); return; }
    if (act === "set-shell") {
      shellKind = el.dataset.shell === "posix" ? "posix" : "powershell";
      try { localStorage.setItem(SHELL_PREF_KEY, shellKind); } catch (_) {}
      renderWorkbench();
      return;
    }
    if (act === "download-patch") { downloadStaticUpdatedJson(); return; }
    if (act === "download-stix") { downloadStix(); return; }
    if (act === "do-start-review") { doStartReview(); return; }
    if (act === "lc-open") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      st.lcOpen = el.dataset.lc || "";
      st.lcFeedback = null;
      renderWorkbench();
      return;
    }
    if (act === "do-supersede") { doSupersede(); return; }
    if (act === "do-resolve") { doResolve(); return; }
    if (act === "jump-blast") { jumpBlast(el.dataset.target); return; }
    if (act === "blast-trace") {
      const inp = document.getElementById("blastInput");
      const t = inp ? (inp.value || "").trim() : "";
      if (t) { activeGraphNodeId = null; runBlast(t); }
      else {
        toast("Enter an assessment ID, #A# anchor, or source hub to trace.", true);
        if (inp) inp.focus();
      }
      return;
    }
    if (act === "blast-clear") {
      activeBlast = null;
      activeGraphNodeId = null;
      graphFocusSelected = false;
      document.getElementById("blastInput").value = "";
      renderGraph(); renderBlastPanel();
      return;
    }
    if (act === "graph-node") {
      onNodeClick(el.dataset.target, el.dataset.nodeId);
      return;
    }
    if (act === "graph-quick-trace") {
      const t = el.dataset.target || "";
      if (!t) return;
      activeGraphNodeId = el.dataset.nodeId || null;
      const inp = document.getElementById("blastInput");
      if (inp) inp.value = t;
      runBlast(t);
      return;
    }
    if (act === "graph-toggle-focus") {
      graphFocusSelected = !graphFocusSelected;
      renderGraph(); renderBlastPanel();
      return;
    }
    if (act === "graph-show-unlinked") {
      graphShowUnlinked = true;
      renderGraph();
      return;
    }
    if (act === "graph-zoom") {
      graphZoomMode = el.dataset.zoom === "100" ? "100" : "fit";
      renderGraph();
      return;
    }
    if (act === "flag-blast") { flagBlastImpacted(); return; }
    if (act === "filter-model") { filterByModelProfile(el.dataset.model, el.dataset.effort); return; }
    if (act === "models-filter") { modelsFilter = el.dataset.filter || "all"; renderModelsView(); return; }
    if (act === "models-sel-visible") {
      const items = getModelsScopedItems();
      const { rows } = getModelsFilteredRows(items);
      rows.forEach(i => { if (!["superseded", "retracted"].includes(i.status)) modelsSelected.add(keyOf(i)); });
      renderModelsView();
      return;
    }
    if (act === "models-sel-unrecorded") {
      const items = getModelsScopedItems();
      items.forEach(i => {
        if (!["superseded", "retracted"].includes(i.status) && (!i.model || !String(i.model).trim())) modelsSelected.add(keyOf(i));
      });
      renderModelsView();
      return;
    }
    if (act === "models-sel-placeholders") {
      const items = getModelsScopedItems();
      items.forEach(i => {
        if (!["superseded", "retracted"].includes(i.status) && isPlaceholderModel(i.model)) modelsSelected.add(keyOf(i));
      });
      renderModelsView();
      return;
    }
    if (act === "models-sel-clear") { modelsSelected.clear(); renderModelsView(); return; }
    if (act === "models-batch-stamp") { submitBatchProvenance(false); return; }
    if (act === "models-batch-clear") { submitBatchProvenance(true); return; }
    if (act === "models-batch-cli") {
      const byKey = new Map((workspace.items || []).map(i => [keyOf(i), i]));
      const sel = Array.from(modelsSelected).map(k => byKey.get(k)).filter(Boolean);
      const cmd = buildBatchStampCliCommand(sel, false);
      if (cmd) copyStr(cmd, "Copied batch stamp-provenance CLI command.");
      return;
    }
    if (act === "print-brief") { window.print(); return; }
    if (act === "copy-brief") { copyBriefMarkdown(); return; }
  });

  document.addEventListener("change", ev => {
    const el = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("[data-change-action]") : null;
    if (!el) return;
    const act = el.dataset.changeAction;
    if (act === "render-archive") { renderArchive(); return; }
    if (act === "toggle-ev") { toggleEv(el.dataset.ev, el); return; }
    if (act === "toggle-kac") { toggleKac(el.dataset.kac, el); return; }
    if (act === "field") { setFieldLive(el.dataset.field, el.value); return; }
    if (act === "scratch-cell") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      if (!el.value) delete st.scratchScores[el.dataset.ck];
      else st.scratchScores[el.dataset.ck] = el.value;
      const y = window.scrollY;
      renderWorkbench();
      window.scrollTo({ top: y, behavior: "auto" });
      restoreFocusByKey(el.dataset.focusKey);
      return;
    }
    if (act === "ach-ovr") { setAchOverride(el.dataset.ck, el.dataset.base, el.value, el.dataset.focusKey); return; }
    if (act === "kac-ovr") { setKacOverride(el.dataset.kac, el.dataset.base, el.value, el.dataset.focusKey); return; }
    if (act === "prov") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      st.provTouched = true;
      st[el.dataset.provField] = el.value;
      const pre = document.getElementById("stampCliPreview");
      if (pre) pre.textContent = buildStampCliCommand(activePayload.meta, st);
      return;
    }
    if (act === "lc") {
      if (!activePayload) return;
      getState(activePayload.meta)[el.dataset.lcField] = el.value;
      return;
    }
    if (act === "lc-chk") {
      if (!activePayload) return;
      getState(activePayload.meta)[el.dataset.lcField] = Boolean(el.checked);
      return;
    }
    if (act === "models-active") { modelsActiveOnly = Boolean(el.checked); renderModelsView(); return; }
    if (act === "models-row-chk") {
      const k = el.dataset.key;
      if (k) {
        if (el.checked) modelsSelected.add(k);
        else modelsSelected.delete(k);
      }
      updateModelsBatchButtons();
      return;
    }
    if (act === "models-all-chk") {
      const items = getModelsScopedItems();
      const { rows } = getModelsFilteredRows(items);
      rows.forEach(i => {
        if (["superseded", "retracted"].includes(i.status)) return;
        if (el.checked) modelsSelected.add(keyOf(i));
        else modelsSelected.delete(keyOf(i));
      });
      renderModelsView();
      return;
    }
    if (act === "models-batch") {
      modelsBatch[el.dataset.batchField] = el.value;
      return;
    }
    if (act === "graph-opts") {
      graphActiveOnly = Boolean(document.getElementById("gActiveOnly").checked);
      graphShowSources = Boolean(document.getElementById("gShowSources").checked);
      graphShowUnlinked = Boolean(document.getElementById("gShowUnlinked").checked);
      graphShowAllAssumptions = Boolean(document.getElementById("gShowAllAssumptions").checked);
      graphFocusSelected = Boolean(document.getElementById("gFocusSelected").checked);
      renderGraph(); renderBlastPanel();
      return;
    }
  });

  document.addEventListener("input", ev => {
    const el = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("[data-input-action]") : null;
    if (!el) return;
    const act = el.dataset.inputAction;
    if (act === "search") {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(renderArchive, 120);
      return;
    }
    if (act === "field") { setFieldLive(el.dataset.field, el.value); return; }
    if (act === "prov") {
      if (!activePayload) return;
      const st = getState(activePayload.meta);
      st.provTouched = true;
      st[el.dataset.provField] = el.value;
      const pre = document.getElementById("stampCliPreview");
      if (pre) pre.textContent = buildStampCliCommand(activePayload.meta, st);
      return;
    }
    if (act === "models-batch") {
      modelsBatch[el.dataset.batchField] = el.value;
      return;
    }
    if (act === "lc") {
      if (!activePayload) return;
      getState(activePayload.meta)[el.dataset.lcField] = el.value;
      return;
    }
  });

  // Track user-initiated drawer toggles only (skip mount-time synthetic open events).
  document.addEventListener("click", ev => {
    const sum = ev.target && typeof ev.target.closest === "function"
      ? ev.target.closest("details.drawer > summary, details.sub-drawer > summary") : null;
    if (!sum || !activePayload) return;
    const drw = sum.parentElement;
    if (!drw || !drw.id) return;
    const st = getState(activePayload.meta);
    // Toggle happens right after click event; inspect opposite of current state.
    const willOpen = !drw.open;
    if (willOpen) { st.openDrawers.add(drw.id); st.openDrawers.delete(`closed:${drw.id}`); }
    else { st.openDrawers.delete(drw.id); st.openDrawers.add(`closed:${drw.id}`); }
  });

  // Keyboard navigation for SVG graph nodes, blast input, and topbar tablist.
  document.addEventListener("keydown", ev => {
    if (ev.target && ev.target.id === "blastInput" && ev.key === "Enter") {
      ev.preventDefault();
      const t = (ev.target.value || "").trim();
      if (t) { activeGraphNodeId = null; runBlast(t); }
      else toast("Enter an assessment ID, #A# anchor, or source hub to trace.", true);
      return;
    }
    const closest = ev.target && typeof ev.target.closest === "function" ? ev.target.closest.bind(ev.target) : null;
    const node = closest ? closest('.node-g[data-action="graph-node"]') : null;
    if (node && (ev.key === "Enter" || ev.key === " ")) {
      ev.preventDefault();
      onNodeClick(node.dataset.target, node.dataset.nodeId);
      return;
    }
    const tabBtn = closest ? closest('[role="tab"]') : null;
    if (tabBtn && (ev.key === "ArrowRight" || ev.key === "ArrowLeft")) {
      ev.preventDefault();
      const tabOrder = ["workbench", "graph", "models"];
      const idx = tabOrder.indexOf(tabBtn.dataset.tab);
      const next = tabOrder[(idx + (ev.key === "ArrowRight" ? 1 : -1) + tabOrder.length) % tabOrder.length];
      switchTab(next);
      const nextBtn = document.querySelector(`[role="tab"][data-tab="${next}"]`);
      if (nextBtn) nextBtn.focus();
    }
  });

  async function init() {
    safeThemeInit();
    try {
      workspace = BOOT.mode === "static"
        ? ((STATIC_BUNDLE && STATIC_BUNDLE.workspace) || workspace)
        : await apiGet("/api/workspace");
      updateHeader();
      populateClaimTypeFilter();
      populateModelFilter();
      populateModelSuggestions();
      renderArchive();
      const first = (workspace.items || []).find(i => !INACTIVE_STATUSES.has(i.status)) || (workspace.items || [])[0];
      if (first) await loadAssessment(first.assessment_id, first.version, true);
    } catch (err) {
      document.getElementById("viewWorkbench").innerHTML = `<div class="card err" role="alert"><strong>Startup error:</strong> ${esc(err.message)}</div>`;
    }
    updateChromeVars();
  }

  init();
})();
</script>
</body>
</html>
"""
