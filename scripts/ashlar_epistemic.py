"""Adapter bridging Ashlar assessment JSON records and the standalone epistemic (.epi) verifier."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from epistemic import ParseError, VerificationReport, parse_file, parse_text, verify_program
from epistemic.ast_nodes import AssessmentDecl, Program, collect_atoms

_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")

_TLP_TO_EPI = {
    "TLP:CLEAR": "CLEAR",
    "TLP:GREEN": "GREEN",
    "TLP:AMBER": "AMBER",
    "TLP:AMBER+STRICT": "AMBER_STRICT",
    "TLP:RED": "RED",
}
_EPI_TO_TLP = {v: k for k, v in _TLP_TO_EPI.items()}


def to_epi_ident(raw_id: str) -> str:
    """Convert an arbitrary Ashlar ID or enum slug into a valid .epi identifier."""
    cleaned = _NON_IDENT_RE.sub("_", str(raw_id or "").strip()).strip("_")
    if not cleaned:
        return "_unnamed"
    if cleaned[0].isdigit():
        return f"_{cleaned}"
    return cleaned


def from_epi_band(name: str) -> str:
    """Convert an .epi band name (realistic_possibility) to Ashlar PHIA slug."""
    return name.replace("_", "-")


def _to_epi_band(slug: str) -> str:
    return slug.replace("-", "_")


def _escape_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")


def _resolve_clearance_ident(clearance: str) -> str:
    return clearance.replace("-", "_")


def _format_epi_time(value: str) -> str:
    """Return unquoted ISO time literal when parser-safe, else quoted string."""
    s = value.strip()
    if re.fullmatch(
        r"\d{4}(?:-(?:Q[1-4]|\d{2}(?:-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?)?))?",
        s,
    ):
        return s
    return f'"{_escape_str(s)}"'


def _extract_upstream_refs(data: dict[str, Any]) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (upstream_asm_ids, [(asm_id, assumption_id), ...]) referenced by this record."""
    asm_ids: list[str] = []
    dep_assumptions: list[tuple[str, str]] = []

    for lk in data.get("links") or []:
        if not isinstance(lk, dict):
            continue
        rel = lk.get("relationship")
        ttype = lk.get("target_type")
        tid = str(lk.get("target_id") or "")
        if rel == "depends_on" and ttype == "assumption" and "#" in tid:
            head, anchor = tid.split("#", 1)
            base_id = head.split("@", 1)[0]
            if base_id and anchor:
                if base_id not in asm_ids:
                    asm_ids.append(base_id)
                pair = (base_id, anchor)
                if pair not in dep_assumptions:
                    dep_assumptions.append(pair)
        elif rel == "depends_on" and ttype == "assessment" and tid:
            base_id = tid.split("@", 1)[0].split("#", 1)[0]
            if base_id and base_id not in asm_ids:
                asm_ids.append(base_id)

    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        sg = ev.get("source_grading") or {}
        if isinstance(sg, dict):
            for dref in sg.get("derived_from") or []:
                if not isinstance(dref, str):
                    continue
                s = dref.strip()
                if s.startswith("internal://assessments/"):
                    base_id = s[len("internal://assessments/") :].split("@", 1)[0].split("#", 1)[0]
                    if base_id and base_id not in asm_ids:
                        asm_ids.append(base_id)
                elif s.startswith("ASM-"):
                    base_id = s.split("@", 1)[0].split("#", 1)[0]
                    if base_id and base_id not in asm_ids:
                        asm_ids.append(base_id)
    return asm_ids, dep_assumptions


def _build_local_circular_map(data: dict[str, Any]) -> tuple[set[str], dict[str, list[str]]]:
    """Return (circular_ev_ids, ev_id -> derived_from_refs)."""
    ev_ids = {
        e["id"]
        for e in (data.get("evidence") or [])
        if isinstance(e, dict) and isinstance(e.get("id"), str) and e["id"]
    }
    derived_map: dict[str, list[str]] = {}
    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict) or not isinstance(ev.get("id"), str):
            continue
        eid = ev["id"]
        sg = ev.get("source_grading") or {}
        refs: list[str] = []
        if isinstance(sg, dict):
            for r in sg.get("derived_from") or []:
                if isinstance(r, str) and r.strip():
                    refs.append(r.strip())
        if refs:
            derived_map[eid] = refs
    for art in data.get("sat_artifacts") or []:
        if isinstance(art, dict) and art.get("technique") == "quality-of-info":
            for cf in art.get("circularity_flags") or []:
                if not isinstance(cf, dict):
                    continue
                eref = cf.get("evidence_ref")
                dref = cf.get("derived_from_ref")
                if isinstance(eref, str) and eref in ev_ids and isinstance(dref, str) and dref.strip():
                    bucket = derived_map.setdefault(eref, [])
                    if dref.strip() not in bucket:
                        bucket.append(dref.strip())

    # Identify local/internal circular items matching cti_assess rules
    uri_to_ids: dict[str, set[str]] = {}
    for ev in data.get("evidence") or []:
        if isinstance(ev, dict) and isinstance(ev.get("id"), str):
            sref = str(ev.get("source_ref") or "").strip().split("#", 1)[0]
            if sref and "://" in sref:
                uri_to_ids.setdefault(sref, set()).add(ev["id"])

    circ: set[str] = set()
    for eid, refs in derived_map.items():
        for r in refs:
            r_base = r.split("#", 1)[0]
            if r in ev_ids or r.startswith("ASM-") or r.startswith("internal://assessments/"):
                circ.add(eid)
            elif r_base in uri_to_ids and (uri_to_ids[r_base] - {eid}):
                circ.add(eid)
    return circ, derived_map


def _is_non_external_uri(source_ref: str) -> bool:
    import cti_assess

    return source_ref.strip().lower().startswith(cti_assess.NON_EXTERNAL_URI_PREFIXES)


def render_epi_from_assessment(
    data: dict[str, Any],
    *,
    known_upstream_ids: set[str] | None = None,
) -> str:
    """Lower an Ashlar assessment JSON record into a readable .epi formal workpaper."""
    import cti_assess

    raw_aid = str(data.get("assessment_id") or "ASM_UNKNOWN")
    epi_aid = to_epi_ident(raw_aid)
    ev_list = [e for e in (data.get("evidence") or []) if isinstance(e, dict)]
    ev_ids = {str(e.get("id")) for e in ev_list if e.get("id")}
    upstream_ids, dep_assumptions = _extract_upstream_refs(data)
    if known_upstream_ids is not None:
        upstream_ids = [u for u in upstream_ids if u in known_upstream_ids and u != raw_aid]
    else:
        upstream_ids = [u for u in upstream_ids if u != raw_aid]
    upstream_set = set(upstream_ids)

    lines: list[str] = [
        f"// Auto-generated epistemic (.epi) workpaper for {raw_aid}",
        "import cti",
    ]
    for up_id in upstream_ids:
        lines.append(f"use {to_epi_ident(up_id)}")
    lines.append("")

    header_parts = [f'id: "{_escape_str(raw_aid)}"']
    tg = data.get("team_governance") if isinstance(data.get("team_governance"), dict) else {}
    clearance = tg.get("dissemination_clearance") if isinstance(tg, dict) else None
    if isinstance(clearance, str) and clearance:
        header_parts.append(f"clearance: Clearance.{_resolve_clearance_ident(clearance)}")

    # Mirror Ashlar's corroboration-gap documentation waiver rule
    has_qoi_gap = any(
        isinstance(a, dict)
        and a.get("technique") == "quality-of-info"
        and bool(a.get("corroboration_gaps"))
        for a in (data.get("sat_artifacts") or [])
    )
    has_non_unverified_fp = any(
        cti_assess._is_first_party_evidence(ev)
        and ((ev.get("source_grading") or {}).get("simple_grade") != "unverified")
        for ev in ev_list
    )
    if has_qoi_gap or has_non_unverified_fp:
        header_parts.append("corroboration_gap_documented: true")

    lines.append(f"assessment {epi_aid} ({', '.join(header_parts)}) {{")

    # Sources (deduplicated by (group, first_party, baseline_only))
    src_map: dict[tuple[str, bool, bool], str] = {}
    ev_src_name: dict[str, str] = {}
    src_lines: list[str] = []
    for ev in ev_list:
        eid = str(ev.get("id") or "")
        sref = str(ev.get("source_ref") or "").strip()
        is_baseline = ev.get("observation_kind") == "baseline-context"
        is_fp = cti_assess._is_first_party_evidence(ev)
        grp_raw = ev.get("source_group")
        grp_str = grp_raw.strip() if isinstance(grp_raw, str) and grp_raw.strip() else sref.split("#", 1)[0] or eid
        key = (grp_str, is_fp, is_baseline)
        if key not in src_map:
            base_sname = to_epi_ident(grp_str)
            if len(base_sname) > 28:
                base_sname = f"SRC_{len(src_map) + 1}"
            sname = base_sname
            suffix = 2
            used_names = set(src_map.values())
            while sname in used_names:
                sname = f"{base_sname}_{suffix}"
                suffix += 1
            src_map[key] = sname
            s_attrs = [f'group: "{_escape_str(grp_str)}"']
            if is_fp:
                s_attrs.append("first_party: true")
            if is_baseline:
                s_attrs.append("baseline_only: true")
            src_lines.append(f"  source {sname} ({', '.join(s_attrs)})")
        ev_src_name[eid] = src_map[key]

    lines.extend(src_lines)
    if src_lines:
        lines.append("")

    # Evidence items
    circ_ids, derived_map = _build_local_circular_map(data)
    for ev in ev_list:
        eid = str(ev.get("id") or "")
        e_ident = to_epi_ident(eid)
        s_ident = ev_src_name[eid]
        e_attrs: list[str] = []
        sg_raw = ev.get("source_grading")
        sg: dict[str, Any] = sg_raw if isinstance(sg_raw, dict) else {}
        adm_raw = sg.get("admiralty_grade")
        adm: dict[str, Any] = adm_raw if isinstance(adm_raw, dict) else {}
        adm_code = adm.get("code")
        if isinstance(adm_code, str) and adm_code:
            e_attrs.append(f"grade: Admiralty.{adm_code}")
        tlp_val = ev.get("tlp")
        if isinstance(tlp_val, str) and tlp_val in _TLP_TO_EPI:
            e_attrs.append(f"tlp: TLP.{_TLP_TO_EPI[tlp_val]}")
        if isinstance(ev.get("captured_at"), str) and ev["captured_at"]:
            e_attrs.append(f"reported_at: {_format_epi_time(ev['captured_at'])}")
        drefs_out: list[str] = []
        for raw_d in derived_map.get(eid, []):
            if raw_d in ev_ids:
                drefs_out.append(to_epi_ident(raw_d))
            elif raw_d.startswith("internal://assessments/"):
                up_base = raw_d[len("internal://assessments/") :].split("@", 1)[0].split("#", 1)[0]
                if up_base in upstream_set:
                    drefs_out.append(to_epi_ident(up_base))
            elif raw_d.startswith("ASM-"):
                up_base = raw_d.split("@", 1)[0].split("#", 1)[0]
                if up_base in upstream_set:
                    drefs_out.append(to_epi_ident(up_base))
        if drefs_out:
            e_attrs.append(f"derived_from: [{', '.join(dict.fromkeys(drefs_out))}]")
        if eid in circ_ids:
            e_attrs.append("diagnostic: false")
        if ev.get("verified_by_human") is True:
            e_attrs.append("verified: true")
        sref = str(ev.get("source_ref") or "")
        if _is_non_external_uri(sref):
            e_attrs.append("external_uri: false")
        attr_str = f" ({', '.join(e_attrs)})" if e_attrs else ""
        lines.append(f"  evidence {e_ident} from {s_ident}{attr_str}")

    # Chronology events
    for art in data.get("sat_artifacts") or []:
        if not isinstance(art, dict) or art.get("technique") != "chronology":
            continue
        lines.append("")
        for ev_item in art.get("events") or []:
            if not isinstance(ev_item, dict) or not ev_item.get("id"):
                continue
            tid = to_epi_ident(str(ev_item["id"]))
            et = str(ev_item.get("event_time") or "unknown")
            et_end = ev_item.get("event_time_end")
            if et != "unknown" and isinstance(et_end, str) and et_end:
                t_expr = f"{et}..{et_end}"
            else:
                t_expr = et
            attrs = [f"time: {_format_epi_time(t_expr)}" if t_expr != "unknown" else "time: unknown"]
            rep_at = ev_item.get("reported_at")
            if isinstance(rep_at, str) and rep_at:
                attrs.append(f"reported_at: {_format_epi_time(rep_at)}")
            eref_idents = [to_epi_ident(str(r)) for r in (ev_item.get("evidence_refs") or []) if str(r) in ev_ids]
            if eref_idents:
                attrs.append(f"evidence: [{', '.join(eref_idents)}]")
            lines.append(f"  event {tid} ({', '.join(attrs)})")

    # ACH partitions
    ach_arts = [a for a in (data.get("sat_artifacts") or []) if isinstance(a, dict) and a.get("technique") == "ach"]
    primary_hyp_idents: list[str] = []
    for a_idx, ach in enumerate(ach_arts):
        hyps = [h for h in (ach.get("hypotheses") or []) if isinstance(h, dict) and h.get("id")]
        if len(hyps) < 2:
            continue
        lines.append("")
        part_name = "ACH_Hypotheses" if a_idx == 0 else f"ACH_Hypotheses_{a_idx + 1}"
        member_idents = [to_epi_ident(str(h["id"])) for h in hyps]
        lines.append(f"  partition {part_name} {{ {', '.join(member_idents)} }}")
        if a_idx == 0:
            claim_raw = data.get("claim")
            claim_obj: dict[str, Any] = claim_raw if isinstance(claim_raw, dict) else {}
            tested = claim_obj.get("tested_hypothesis_ids")
            if isinstance(tested, list) and tested:
                valid_h = {str(h["id"]) for h in hyps}
                primary_hyp_idents = [to_epi_ident(str(t)) for t in tested if str(t) in valid_h]
            elif isinstance(ach.get("leading_hypothesis_id"), str) and ach["leading_hypothesis_id"]:
                primary_hyp_idents = [to_epi_ident(ach["leading_hypothesis_id"])]

    # KAC assumptions
    local_kac_idents: list[str] = []
    for art in data.get("sat_artifacts") or []:
        if not isinstance(art, dict) or art.get("technique") != "kac":
            continue
        assumptions = [a for a in (art.get("assumptions") or []) if isinstance(a, dict) and a.get("id")]
        if assumptions:
            lines.append("")
        for a in assumptions:
            a_ident = to_epi_ident(str(a["id"]))
            local_kac_idents.append(a_ident)
            frag = str(a.get("fragility") or "medium")
            status = str(a.get("status") or "unverified")
            stmt = _escape_str(str(a.get("statement") or ""))[:140]
            stmt_part = f' "{stmt}"' if stmt else ""
            lines.append(f"  assumption {a_ident} (fragility: Fragility.{frag}, status: {status}){stmt_part}")

    # Active claim or collection-gap halt
    lines.append("")
    if data.get("status") == "collection-gap":
        for gap in data.get("collection_gaps") or []:
            if not isinstance(gap, dict) or not gap.get("id"):
                continue
            gid = to_epi_ident(str(gap["id"]))
            g_desc = _escape_str(str(gap.get("gap") or ""))[:160]
            lines.append(f'  halt_gap {gid} "{g_desc}"')
    else:
        judgment_raw = data.get("judgment")
        judgment: dict[str, Any] = judgment_raw if isinstance(judgment_raw, dict) else {}
        ai_j_raw = judgment.get("ai_judgment")
        ai_j: dict[str, Any] | None = ai_j_raw if isinstance(ai_j_raw, dict) else None
        eff_j_raw = judgment.get("effective_judgment")
        eff_j: dict[str, Any] = eff_j_raw if isinstance(eff_j_raw, dict) else {}
        src_j = ai_j if (ai_j and ai_j.get("estimative_probability") and ai_j.get("analytic_confidence")) else eff_j
        phia = src_j.get("estimative_probability")
        conf = src_j.get("analytic_confidence")
        if isinstance(phia, str) and isinstance(conf, str):
            given_parts: list[str] = []
            if len(primary_hyp_idents) == 1:
                given_parts.append(primary_hyp_idents[0])
            elif len(primary_hyp_idents) > 1:
                given_parts.append(f"({' | '.join(primary_hyp_idents)})")
            for aid_k in local_kac_idents:
                given_parts.append(aid_k)
            for up_id, up_a in dep_assumptions:
                if up_id in upstream_set:
                    given_parts.append(f"{to_epi_ident(up_id)}.{to_epi_ident(up_a)}")
            given_clause = f" given {' & '.join(given_parts)}" if given_parts else ""
            # Only pass tested_ids when ACH hypotheses exist
            tested_attr = ""
            if primary_hyp_idents:
                tested_attr = f", tested: [{', '.join(primary_hyp_idents)}]"
            lines.append(
                f"  claim Primary_Claim{given_clause}\n"
                f"    => (prob: PHIA.{_to_epi_band(phia)}, confidence: Confidence.{conf}{tested_attr})"
            )

    lines.append("}")
    return "\n".join(lines) + "\n"


def _build_virtual_resolver(
    workspace_dir: Path,
    exclude_assessment_id: str | None = None,
) -> Any:
    """Resolve `use <ASM_ID>` from sibling .epi files or auto-lowered sibling .json assessments."""
    import cti_assess

    by_epi_name: dict[str, tuple[Path, dict[str, Any]]] = {}
    if workspace_dir.is_dir():
        for p in cti_assess.discover_assessment_files(workspace_dir):
            try:
                rec = cti_assess.load_record(p)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            aid = str(rec.get("assessment_id") or "")
            if not aid or aid == exclude_assessment_id:
                continue
            key = to_epi_ident(aid)
            status = str(rec.get("status") or "")
            is_active = status not in cti_assess.INACTIVE_STATUSES
            prev = by_epi_name.get(key)
            if prev is None:
                by_epi_name[key] = (p, rec)
            else:
                prev_active = str(prev[1].get("status") or "") not in cti_assess.INACTIVE_STATUSES
                prev_ver = int(prev[1].get("version", 1))
                cur_ver = int(rec.get("version", 1))
                if (is_active and not prev_active) or (is_active == prev_active and cur_ver > prev_ver):
                    by_epi_name[key] = (p, rec)

    known_raw_ids = {str(rec.get("assessment_id")) for _, rec in by_epi_name.values()}

    def _resolve(name: str) -> Program | None:
        entry = by_epi_name.get(name)
        if entry is None:
            return None
        p, rec = entry
        prov_raw = rec.get("provenance")
        prov: dict[str, Any] = prov_raw if isinstance(prov_raw, dict) else {}
        fwp = prov.get("formal_workpaper_ref")
        if isinstance(fwp, str) and fwp:
            try:
                fwp_path = cti_assess.resolve_workpaper_path(p, fwp)
                if fwp_path.is_file():
                    return parse_file(fwp_path)
            except (ValueError, ParseError, OSError):
                pass
        epi_text = render_epi_from_assessment(rec, known_upstream_ids=known_raw_ids)
        return parse_text(epi_text, filename=f"<lowered:{rec.get('assessment_id')}>")

    return _resolve


def _find_matching_assessment(program: Program, target_id: str) -> AssessmentDecl | None:
    target_ident = to_epi_ident(target_id)
    for asm in program.assessments:
        if asm.external_id == target_id or asm.name == target_ident:
            return asm
    if len(program.assessments) == 1:
        return program.assessments[0]
    return None


def _load_upstream_assessments(
    prog: Program,
    search_paths: list[Path],
    virtual_resolver: Any,
) -> dict[str, AssessmentDecl]:
    """Load all AssessmentDecl nodes reachable from prog via `use` declarations."""
    from epistemic.parser import ModuleLoader

    loader = ModuleLoader(search_paths=search_paths, virtual_resolver=virtual_resolver)
    assessments: dict[str, AssessmentDecl] = {}
    visiting: set[str] = set()
    visited_progs: set[int] = set()

    def _visit(p: Program, is_root: bool = False) -> None:
        pid = id(p)
        if pid in visited_progs:
            return
        visited_progs.add(pid)
        for use in p.uses:
            if use.assessment_name in assessments or use.assessment_name in visiting:
                continue
            try:
                u_prog = loader.resolve_assessment(use.assessment_name, use.span, visiting)
            except (FileNotFoundError, ParseError, ValueError):
                continue
            visiting.add(use.assessment_name)
            _visit(u_prog)
            visiting.discard(use.assessment_name)
        for a in p.assessments:
            if a.name in assessments and not is_root:
                continue
            assessments[a.name] = a

    _visit(prog, is_root=True)
    return assessments


def _referenced_upstream_ids(data: dict[str, Any]) -> set[str]:
    """Return normalized epi identifiers of upstream assessments referenced in links[] or evidence[]."""
    refs: set[str] = set()
    for lk in data.get("links") or []:
        if not isinstance(lk, dict):
            continue
        if lk.get("target_type") in {"assessment", "assumption"}:
            tid = str(lk.get("target_id") or "")
            base_id = tid.split("@", 1)[0].split("#", 1)[0].strip()
            if base_id:
                refs.add(to_epi_ident(base_id))
    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        sref = str(ev.get("source_ref") or "").strip()
        if sref.startswith("internal://assessments/"):
            base_id = sref[len("internal://assessments/") :].split("@", 1)[0].split("#", 1)[0].strip()
            if base_id:
                refs.add(to_epi_ident(base_id))
        sg = ev.get("source_grading") or {}
        if isinstance(sg, dict):
            for dref in sg.get("derived_from") or []:
                if not isinstance(dref, str):
                    continue
                s = dref.strip()
                if s.startswith("internal://assessments/"):
                    base_id = s[len("internal://assessments/") :].split("@", 1)[0].split("#", 1)[0].strip()
                else:
                    base_id = s.split("@", 1)[0].split("#", 1)[0].strip()
                if base_id:
                    refs.add(to_epi_ident(base_id))
    return refs


def _classify_upstream_atom(
    module_name: str,
    atom_name: str,
    upstream_assessments: dict[str, AssessmentDecl] | None,
) -> tuple[str, AssessmentDecl | None]:
    """Classify an upstream atom as 'hypothesis', 'assumption', or 'unknown'."""
    if not upstream_assessments or module_name not in upstream_assessments:
        return ("unknown", None)
    up_asm = upstream_assessments[module_name]
    up_assumptions = {a.name for a in up_asm.assumptions}
    up_hypotheses = {h.name for h in up_asm.hypotheses} | {
        m for part in up_asm.partitions for m in part.members
    }
    if atom_name in up_hypotheses and atom_name not in up_assumptions:
        return ("hypothesis", up_asm)
    if atom_name in up_assumptions:
        return ("assumption", up_asm)
    return ("unknown", up_asm)


def _cross_check_epi_vs_json(
    data: dict[str, Any],
    asm: AssessmentDecl,
    path: Path,
    ref_label: str,
    *,
    upstream_assessments: dict[str, AssessmentDecl] | None = None,
) -> tuple[list[str], list[str]]:
    """Verify structural and judgment sync between a verified .epi AssessmentDecl and assessment.json."""
    errors: list[str] = []
    warnings: list[str] = []
    aid = str(data.get("assessment_id") or "")

    # 1. Identity check
    if asm.external_id and asm.external_id != aid:
        errors.append(
            f"{path}: [formal:{ref_label}] assessment id mismatch: .epi='{asm.external_id}', JSON='{aid}'."
        )
    elif not asm.external_id and asm.name != to_epi_ident(aid):
        errors.append(
            f"{path}: [formal:{ref_label}] assessment name '{asm.name}' does not match JSON assessment_id '{aid}'."
        )

    # 2. Clearance check
    tg = data.get("team_governance") if isinstance(data.get("team_governance"), dict) else {}
    json_clr = tg.get("dissemination_clearance") if isinstance(tg, dict) else None
    if isinstance(json_clr, str) and json_clr:
        expected_epi_clr = _resolve_clearance_ident(json_clr)
        if asm.clearance is None or asm.clearance[1] != expected_epi_clr:
            got_clr = f"{asm.clearance[0]}.{asm.clearance[1]}" if asm.clearance else "unset"
            errors.append(
                f"{path}: [formal:{ref_label}] clearance mismatch: JSON='{json_clr}', .epi='{got_clr}'."
            )

    # 3. Evidence coverage & TLP parity
    epi_ev_map = {e.name: e for e in asm.evidence}
    circ_ids, _ = _build_local_circular_map(data)
    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict) or not ev.get("id"):
            continue
        eid = str(ev["id"])
        e_ident = to_epi_ident(eid)
        if ev.get("observation_kind") == "baseline-context" and e_ident not in epi_ev_map:
            continue
        if e_ident not in epi_ev_map:
            errors.append(f"{path}: [formal:{ref_label}] evidence '{eid}' missing from .epi workpaper.")
            continue
        epi_ev = epi_ev_map[e_ident]
        j_tlp = ev.get("tlp")
        if isinstance(j_tlp, str) and j_tlp in _TLP_TO_EPI:
            want_tlp = _TLP_TO_EPI[j_tlp]
            if epi_ev.tlp is None or epi_ev.tlp[1] != want_tlp:
                got_tlp = f"{epi_ev.tlp[0]}.{epi_ev.tlp[1]}" if epi_ev.tlp else "unset"
                errors.append(
                    f"{path}: [formal:{ref_label}] evidence '{eid}' TLP mismatch: JSON='{j_tlp}', .epi='{got_tlp}'."
                )
        if eid in circ_ids and not epi_ev.derived_from:
            errors.append(
                f"{path}: [formal:{ref_label}] circular evidence '{eid}' must declare derived_from in .epi workpaper."
            )

    # 4. Local KAC assumption parity
    epi_a_map = {a.name: a for a in asm.assumptions}
    for art in data.get("sat_artifacts") or []:
        if not isinstance(art, dict) or art.get("technique") != "kac":
            continue
        for a in art.get("assumptions") or []:
            if not isinstance(a, dict) or not a.get("id"):
                continue
            a_ident = to_epi_ident(str(a["id"]))
            if a_ident not in epi_a_map:
                errors.append(
                    f"{path}: [formal:{ref_label}] KAC assumption '{a['id']}' missing from .epi workpaper."
                )
                continue
            ea = epi_a_map[a_ident]
            if ea.status != a.get("status"):
                errors.append(
                    f"{path}: [formal:{ref_label}] assumption '{a['id']}' status mismatch: JSON='{a.get('status')}', .epi='{ea.status}'."
                )
            if ea.fragility is not None and ea.fragility[1] != a.get("fragility"):
                errors.append(
                    f"{path}: [formal:{ref_label}] assumption '{a['id']}' fragility mismatch: JSON='{a.get('fragility')}', .epi='{ea.fragility[1]}'."
                )

    # 5. Upstream dependencies referenced in claims:
    #    - assumptions require depends_on assumption link in links[]
    #    - hypotheses / partition members only require the upstream assessment to be referenced
    link_pairs = set()
    for lk in data.get("links") or []:
        if isinstance(lk, dict) and lk.get("relationship") == "depends_on" and lk.get("target_type") == "assumption":
            tid = str(lk.get("target_id") or "")
            if "#" in tid:
                head, anchor = tid.split("#", 1)
                link_pairs.add((to_epi_ident(head.split("@", 1)[0]), to_epi_ident(anchor)))
    referenced_upstream = _referenced_upstream_ids(data)
    for cl in asm.claims:
        if cl.given is None:
            continue
        for atom in collect_atoms(cl.given):
            if atom.module and atom.module != asm.name:
                kind, up_asm = _classify_upstream_atom(atom.module, atom.name, upstream_assessments)
                if kind == "hypothesis":
                    if atom.module not in referenced_upstream:
                        up_label = up_asm.external_id if up_asm and up_asm.external_id else atom.module.replace("_", "-")
                        errors.append(
                            f"{path}: [formal:{ref_label}] claim '{cl.name}' references upstream hypothesis "
                            f"'{atom.module}.{atom.name}' without referencing '{up_label}' in links[] or evidence[]."
                        )
                elif (atom.module, atom.name) not in link_pairs:
                    errors.append(
                        f"{path}: [formal:{ref_label}] claim '{cl.name}' depends on '{atom.module}.{atom.name}' "
                        f"without matching depends_on assumption link in JSON links[]."
                    )

    # 6. Status & judgment sync (human-overridden preserves human authority with a warning)
    status = str(data.get("status") or "")
    if status == "collection-gap":
        if not asm.halt_gaps:
            errors.append(
                f"{path}: [formal:{ref_label}] status 'collection-gap' requires at least one halt_gap in .epi workpaper."
            )
        if asm.claims:
            errors.append(
                f"{path}: [formal:{ref_label}] status 'collection-gap' must not have active claim(s) in .epi workpaper."
            )
        return errors, warnings

    if not asm.claims:
        errors.append(
            f"{path}: [formal:{ref_label}] active status '{status}' requires a claim declaration in .epi workpaper."
        )
        return errors, warnings

    primary_claim = asm.claims[0]
    epi_phia = from_epi_band(primary_claim.prob.band) if primary_claim.prob.band else None
    epi_conf = primary_claim.confidence[1]

    judgment_raw = data.get("judgment")
    judgment: dict[str, Any] = judgment_raw if isinstance(judgment_raw, dict) else {}
    ai_j_raw = judgment.get("ai_judgment")
    ai_j: dict[str, Any] | None = ai_j_raw if isinstance(ai_j_raw, dict) else None
    eff_j_raw = judgment.get("effective_judgment")
    eff_j: dict[str, Any] = eff_j_raw if isinstance(eff_j_raw, dict) else {}
    set_by = str(eff_j.get("set_by") or "")

    if ai_j is not None and epi_phia is not None:
        if ai_j.get("estimative_probability") != epi_phia:
            errors.append(
                f"{path}: [formal:{ref_label}] ai_judgment.estimative_probability "
                f"('{ai_j.get('estimative_probability')}') does not match .epi claim '{primary_claim.name}' ('{epi_phia}')."
            )
        if ai_j.get("analytic_confidence") != epi_conf:
            errors.append(
                f"{path}: [formal:{ref_label}] ai_judgment.analytic_confidence "
                f"('{ai_j.get('analytic_confidence')}') does not match .epi claim '{primary_claim.name}' ('{epi_conf}')."
            )

    if eff_j and epi_phia is not None:
        eff_p = eff_j.get("estimative_probability")
        eff_c = eff_j.get("analytic_confidence")
        if eff_p != epi_phia or eff_c != epi_conf:
            if set_by == "human-overridden":
                warnings.append(
                    f"{path}: [formal:{ref_label}] human-overridden effective_judgment ({eff_p} / {eff_c}) "
                    f"intentionally departs from .epi AI claim ({epi_phia} / {epi_conf})."
                )
            else:
                errors.append(
                    f"{path}: [formal:{ref_label}] effective_judgment ({eff_p} / {eff_c}) does not match "
                    f".epi claim '{primary_claim.name}' ({epi_phia} / {epi_conf})."
                )

    return errors, warnings


def verify_assessment_formal(
    data: dict[str, Any],
    assessment_path: Path,
    *,
    workspace_dir: Path | None = None,
    epi_wp_overrides: dict[Path, str] | None = None,
    allow_auto_lower: bool = False,
) -> tuple[list[str], list[str], dict[str, Any] | None]:
    """Verify an assessment against its attached .epi workpaper (or auto-lowered JSON when requested)."""
    import cti_assess

    ws_dir = workspace_dir if workspace_dir is not None else assessment_path.parent
    prov_raw = data.get("provenance")
    prov: dict[str, Any] = prov_raw if isinstance(prov_raw, dict) else {}
    fwp_ref = prov.get("formal_workpaper_ref")
    aid = str(data.get("assessment_id") or "")
    v_resolver = _build_virtual_resolver(ws_dir, exclude_assessment_id=aid)

    if isinstance(fwp_ref, str) and fwp_ref:
        try:
            fwp_path = cti_assess.resolve_workpaper_path(assessment_path, fwp_ref)
        except ValueError as exc:
            return ([f"{assessment_path}: Unsafe provenance.formal_workpaper_ref: {exc}"], [], None)
        override_text = epi_wp_overrides.get(fwp_path.resolve()) if epi_wp_overrides else None
        if override_text is not None:
            try:
                prog = parse_text(override_text, filename=str(fwp_path))
            except ParseError as exc:
                return ([f"{assessment_path}: [formal:{fwp_ref}] {exc}"], [], None)
        elif not fwp_path.is_file():
            return ([f"{assessment_path}: provenance.formal_workpaper_ref not found: {fwp_ref}"], [], None)
        else:
            try:
                prog = parse_file(fwp_path)
            except (ParseError, OSError, UnicodeDecodeError) as exc:
                return ([f"{assessment_path}: [formal:{fwp_ref}] {exc}"], [], None)

        search_paths = [fwp_path.parent, ws_dir, ws_dir / "workpapers"]
        report: VerificationReport = verify_program(
            prog,
            search_paths=search_paths,
            virtual_resolver=v_resolver,
        )
        errors = [f"{assessment_path}: [formal:{fwp_ref}] {d.format()}" for d in report.errors]
        warnings = [f"{assessment_path}: [formal:{fwp_ref}] {d.format()}" for d in report.warnings]

        asm = _find_matching_assessment(prog, aid)
        if asm is None:
            errors.append(f"{assessment_path}: [formal:{fwp_ref}] .epi workpaper contains no assessment block.")
        else:
            upstream_assessments = _load_upstream_assessments(prog, search_paths, v_resolver)
            sync_errs, sync_warns = _cross_check_epi_vs_json(
                data,
                asm,
                assessment_path,
                fwp_ref,
                upstream_assessments=upstream_assessments,
            )
            errors.extend(sync_errs)
            warnings.extend(sync_warns)
        return errors, warnings, report.to_dict()

    if not allow_auto_lower:
        return ([], [], None)

    known_raw_ids: set[str] = set()
    if ws_dir.is_dir():
        for p in cti_assess.discover_assessment_files(ws_dir):
            try:
                rec = cti_assess.load_record(p)
                if rec.get("assessment_id"):
                    known_raw_ids.add(str(rec["assessment_id"]))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
    epi_text = render_epi_from_assessment(data, known_upstream_ids=known_raw_ids)
    try:
        prog = parse_text(epi_text, filename=f"<lowered:{aid}>")
    except ParseError as exc:
        return ([f"{assessment_path}: [auto-lowered] {exc}"], [], None)
    report = verify_program(prog, search_paths=[ws_dir, ws_dir / "workpapers"], virtual_resolver=v_resolver)
    errors = [f"{assessment_path}: [auto-lowered] {d.format()}" for d in report.errors]
    warnings = [f"{assessment_path}: [auto-lowered] {d.format()}" for d in report.warnings]
    return errors, warnings, report.to_dict()


def sync_epi_to_assessment(
    epi_path: Path,
    assessment_path: Path,
    *,
    if_updated_at: str | None = None,
    dry_run: bool = False,
    schema_path: Path | None = None,
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Verify an .epi workpaper and sync formal_workpaper_ref + formal fields into assessment.json."""
    import cti_assess

    if schema_path is None:
        schema_path = cti_assess.DEFAULT_SCHEMA_PATH
    if not epi_path.is_file():
        return ({}, [f"Epistemic workpaper not found: {epi_path}"], [])

    try:
        rel_ref = epi_path.resolve().relative_to(assessment_path.parent.resolve()).as_posix()
    except ValueError:
        return (
            {},
            [f"Epistemic workpaper '{epi_path}' must reside inside '{assessment_path.parent}' (typically workpapers/)."],
            [],
        )

    data = cti_assess.load_record(assessment_path)
    cti_assess._check_optimistic_lock(data, if_updated_at, assessment_path)
    aid = str(data.get("assessment_id") or "")
    v_resolver = _build_virtual_resolver(assessment_path.parent, exclude_assessment_id=aid)

    try:
        prog = parse_file(epi_path)
    except ParseError as exc:
        return ({}, [str(exc)], [])

    search_paths = [epi_path.parent, assessment_path.parent, assessment_path.parent / "workpapers"]
    report = verify_program(
        prog,
        search_paths=search_paths,
        virtual_resolver=v_resolver,
    )
    if not report.ok:
        return (
            report.to_dict(),
            [d.format() for d in report.errors],
            [d.format() for d in report.warnings],
        )

    upstream_assessments = _load_upstream_assessments(prog, search_paths, v_resolver)

    asm = _find_matching_assessment(prog, aid)
    if asm is None:
        return ({}, [f"{epi_path}: Contains no assessment declaration."], [])

    prov = data.setdefault("provenance", {})
    prov["formal_workpaper_ref"] = rel_ref

    # Ensure local KAC assumptions declared in .epi exist in JSON (scaffold missing entries)
    if asm.assumptions:
        sat_list = data.setdefault("sat_artifacts", [])
        kac_art = next((a for a in sat_list if isinstance(a, dict) and a.get("technique") == "kac"), None)
        if kac_art is None:
            kac_art = {"technique": "kac", "assumptions": []}
            sat_list.append(kac_art)
        existing_kac = {to_epi_ident(str(a.get("id") or "")): a for a in kac_art["assumptions"] if isinstance(a, dict)}
        for ea in asm.assumptions:
            if ea.name not in existing_kac:
                frag_val = ea.fragility[1] if ea.fragility else "medium"
                kac_art["assumptions"].append(
                    {
                        "id": ea.name,
                        "statement": ea.description or f"Assumption {ea.name}",
                        "fragility": frag_val,
                        "status": ea.status,
                        "impact_if_wrong": "Re-evaluate downstream claim if assumption fails.",
                    }
                )
            else:
                existing_kac[ea.name]["status"] = ea.status
                if ea.fragility:
                    existing_kac[ea.name]["fragility"] = ea.fragility[1]

    # Ensure upstream assumption dependencies appear in links[] (skip upstream hypotheses)
    links = data.setdefault("links", [])
    existing_links = {
        (lk.get("relationship"), lk.get("target_type"), str(lk.get("target_id") or ""))
        for lk in links
        if isinstance(lk, dict)
    }
    for cl in asm.claims:
        if cl.given is None:
            continue
        for atom in collect_atoms(cl.given):
            if atom.module and atom.module != asm.name:
                kind, up_asm = _classify_upstream_atom(atom.module, atom.name, upstream_assessments)
                if kind == "hypothesis":
                    continue
                up_ext_id = up_asm.external_id if up_asm and up_asm.external_id else atom.module.replace("_", "-")
                target_id = f"{up_ext_id}#{atom.name}"
                # Also skip if already matched with normalized form
                norm_existing = {
                    (to_epi_ident(tid.split("#", 1)[0].split("@", 1)[0]), to_epi_ident(tid.split("#", 1)[1]))
                    for rel, tt, tid in existing_links
                    if rel == "depends_on" and tt == "assumption" and "#" in tid
                }
                if (atom.module, atom.name) not in norm_existing:
                    links.append(
                        {
                            "relationship": "depends_on",
                            "target_type": "assumption",
                            "target_id": target_id,
                            "note": f"Synced from formal workpaper {rel_ref}.",
                        }
                    )
                    existing_links.add(("depends_on", "assumption", target_id))

    # Sync primary claim judgment or collection-gap halt
    judgment = data.setdefault("judgment", {})
    eff_j = judgment.setdefault("effective_judgment", {})
    if asm.halt_gaps and not asm.claims:
        data["status"] = "collection-gap"
        if isinstance(judgment.get("ai_judgment"), dict):
            judgment["ai_judgment"]["estimative_probability"] = None
            judgment["ai_judgment"]["analytic_confidence"] = None
        eff_j["estimative_probability"] = None
        eff_j["analytic_confidence"] = None
    elif asm.claims:
        primary = asm.claims[0]
        if primary.prob.band:
            phia_val = from_epi_band(primary.prob.band)
            conf_val = primary.confidence[1]
            if isinstance(judgment.get("ai_judgment"), dict):
                judgment["ai_judgment"]["estimative_probability"] = phia_val
                judgment["ai_judgment"]["analytic_confidence"] = conf_val
            if eff_j.get("set_by") in {"ai-unreviewed", "human-authored", None}:
                eff_j["estimative_probability"] = phia_val
                eff_j["analytic_confidence"] = conf_val
        if primary.tested_ids:
            claim_obj = data.setdefault("claim", {})
            claim_obj["tested_hypothesis_ids"] = list(primary.tested_ids)

    data["updated_at"] = cti_assess.utc_now_iso()
    val_errs, val_warns = cti_assess.validate_record(data, assessment_path, schema_path=schema_path)
    if val_errs:
        return (report.to_dict(), val_errs, val_warns)

    if not dry_run:
        cti_assess.save_json(assessment_path, data)

    summary = {
        "assessment_id": aid,
        "formal_workpaper_ref": rel_ref,
        "dry_run": dry_run,
        "verification": report.to_dict(),
    }
    return summary, [], val_warns


def verify_target(target: Path, *, formal_only: bool = False) -> dict[str, Any]:
    """Run formal epistemic verification on a .epi file, .json assessment, or directory."""
    import cti_assess

    if target.is_file() and target.suffix.lower() == ".epi":
        prog = parse_file(target)
        report = verify_program(prog, search_paths=[target.parent])
        return {
            "mode": "epi-file",
            "path": str(target),
            "ok": report.ok,
            "count": len(report.summaries),
            "error_count": len(report.errors),
            "warning_count": len(report.warnings),
            "report": report.to_dict(),
        }

    files = cti_assess.discover_assessment_files(target)
    ws_dir = target if target.is_dir() else target.parent
    results: list[dict[str, Any]] = []
    total_errs = 0
    total_warns = 0
    for fp in files:
        rec = cti_assess.load_record(fp)
        prov_raw = rec.get("provenance")
        prov: dict[str, Any] = prov_raw if isinstance(prov_raw, dict) else {}
        has_fwp = isinstance(prov.get("formal_workpaper_ref"), str) and bool(prov.get("formal_workpaper_ref"))
        if formal_only and not has_fwp:
            continue
        errs, warns, rep = verify_assessment_formal(
            rec,
            fp,
            workspace_dir=ws_dir,
            allow_auto_lower=not formal_only,
        )
        total_errs += len(errs)
        total_warns += len(warns)
        results.append(
            {
                "assessment_id": rec.get("assessment_id"),
                "path": fp.relative_to(ws_dir).as_posix() if target.is_dir() else fp.name,
                "mode": "formal-workpaper" if has_fwp else "auto-lowered",
                "ok": len(errs) == 0,
                "errors": errs,
                "warnings": warns,
                "report": rep,
            }
        )
    return {
        "mode": "ashlar-workspace",
        "path": str(target),
        "ok": total_errs == 0,
        "count": len(results),
        "error_count": total_errs,
        "warning_count": total_warns,
        "items": results,
    }
