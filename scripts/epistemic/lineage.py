"""Provenance lineage DAG cycle detector, independence reducer, and policy ceiling evaluator."""

from __future__ import annotations

from dataclasses import dataclass

from .ast_nodes import (
    AssessmentDecl,
    AssumptionDecl,
    ClaimDecl,
    EvidenceDecl,
    PolicyRuleDecl,
    SourceDecl,
    collect_atoms,
)
from .diagnostics import Diagnostic
from .lattice import CompiledLattice


@dataclass(frozen=True)
class LineageSummary:
    """Resolved provenance independence summary for an assessment."""

    independent_groups: tuple[str, ...]
    circular_evidence: tuple[str, ...]
    has_first_party: bool
    has_verified_first_party: bool


def _resolve_root_sources(
    asm_name: str,
    ev_name: str,
    assessments: dict[str, AssessmentDecl],
    visiting: set[tuple[str, str]],
    memo: dict[tuple[str, str], tuple[set[str], bool, bool]],
) -> tuple[set[str], bool, bool]:
    """Walk derived_from chains to root non-baseline source groups.

    Returns (groups, has_first_party, has_verified_first_party).
    """
    key = (asm_name, ev_name)
    if key in memo:
        return memo[key]
    if key in visiting:
        return (set(), False, False)
    asm = assessments.get(asm_name)
    if asm is None:
        return (set(), False, False)
    ev_map = {e.name: e for e in asm.evidence}
    src_map = {s.name: s for s in asm.sources}
    ev = ev_map.get(ev_name)
    if ev is None:
        return (set(), False, False)
    src = src_map.get(ev.source_name)
    if src is not None and src.baseline_only:
        res: tuple[set[str], bool, bool] = (set(), False, False)
        memo[key] = res
        return res

    visiting.add(key)
    groups: set[str] = set()
    has_fp = False
    has_vfp = False

    if ev.derived_from:
        for dref in ev.derived_from:
            if "." in dref:
                target_asm_name, target_ev_name = dref.split(".", 1)
                if target_asm_name in assessments:
                    tg, tfp, tvfp = _resolve_root_sources(
                        target_asm_name, target_ev_name, assessments, visiting, memo
                    )
                    groups.update(tg)
                    has_fp = has_fp or tfp
                    has_vfp = has_vfp or tvfp
                else:
                    groups.add(dref)
            elif dref in ev_map:
                tg, tfp, tvfp = _resolve_root_sources(asm_name, dref, assessments, visiting, memo)
                groups.update(tg)
                has_fp = has_fp or tfp
                has_vfp = has_vfp or tvfp
            elif dref in assessments:
                target_asm = assessments[dref]
                for tev in target_asm.evidence:
                    tg, tfp, tvfp = _resolve_root_sources(dref, tev.name, assessments, visiting, memo)
                    groups.update(tg)
                    has_fp = has_fp or tfp
                    has_vfp = has_vfp or tvfp
            else:
                # External upstream reference string
                groups.add(dref)
    else:
        if src is not None:
            grp = src.group or src.name
            groups.add(grp)
            if src.first_party:
                has_fp = True
                if ev.verified:
                    has_vfp = True
        else:
            groups.add(ev.source_name)

    visiting.remove(key)
    res = (groups, has_fp, has_vfp)
    memo[key] = res
    return res


def detect_lineage_cycles(assessments: dict[str, AssessmentDecl]) -> list[Diagnostic]:
    """Detect direct or transitive cycles across local and cross-assessment derived_from edges."""
    diags: list[Diagnostic] = []
    adj: dict[str, list[tuple[str, EvidenceDecl]]] = {}

    for asm_name, asm in assessments.items():
        ev_names = {e.name for e in asm.evidence}
        for ev in asm.evidence:
            node = f"{asm_name}.{ev.name}"
            edges: list[tuple[str, EvidenceDecl]] = []
            for dref in ev.derived_from:
                if "." in dref:
                    t_asm, t_ev = dref.split(".", 1)
                    if t_asm in assessments:
                        edges.append((f"{t_asm}.{t_ev}", ev))
                elif dref in ev_names:
                    edges.append((f"{asm_name}.{dref}", ev))
                elif dref in assessments:
                    for tev in assessments[dref].evidence:
                        edges.append((f"{dref}.{tev.name}", ev))
            adj[node] = edges

    # 0=unvisited, 1=visiting, 2=done
    color: dict[str, int] = {}
    stack: list[str] = []
    reported: set[tuple[str, ...]] = set()

    def _dfs(u: str) -> None:
        color[u] = 1
        stack.append(u)
        for v, ev in adj.get(u, []):
            state = color.get(v, 0)
            if state == 1:
                idx = stack.index(v) if v in stack else 0
                cycle_nodes = tuple(stack[idx:] + [v])
                if cycle_nodes not in reported:
                    reported.add(cycle_nodes)
                    diags.append(
                        Diagnostic(
                            code="LINEAGE_CYCLE",
                            severity="error",
                            message=f"Circular derived_from cycle detected: {' -> '.join(cycle_nodes)}.",
                            span=ev.span,
                            context={"cycle": list(cycle_nodes)},
                        )
                    )
            elif state == 0 and v in adj:
                _dfs(v)
        stack.pop()
        color[u] = 2

    for node in sorted(adj.keys()):
        if color.get(node, 0) == 0:
            _dfs(node)

    return diags


def analyze_assessment_lineage(
    assessment: AssessmentDecl,
    assessments: dict[str, AssessmentDecl],
    policies: tuple[PolicyRuleDecl, ...],
) -> tuple[LineageSummary, list[Diagnostic]]:
    """Compute independent source groups, circular items, and check circular-diagnostic policy."""
    diags: list[Diagnostic] = []
    ev_names = {e.name for e in assessment.evidence}
    src_map: dict[str, SourceDecl] = {s.name: s for s in assessment.sources}
    circular: list[str] = []

    check_circular_diag = any(p.kind == "circular_diagnostic_forbidden" for p in policies)

    for ev in assessment.evidence:
        if ev.source_name not in src_map:
            diags.append(
                Diagnostic(
                    code="UNKNOWN_SOURCE",
                    severity="error",
                    message=f"Evidence '{ev.name}' references undefined source '{ev.source_name}'.",
                    span=ev.span,
                )
            )
        is_circ = any(
            dref in ev_names
            or dref in assessments
            or ("." in dref and dref.split(".", 1)[0] in assessments)
            for dref in ev.derived_from
        )
        if is_circ:
            circular.append(ev.name)
            if check_circular_diag and ev.diagnostic:
                diags.append(
                    Diagnostic(
                        code="CIRCULAR_DIAGNOSTIC",
                        severity="error",
                        message=(
                            f"Evidence '{ev.name}' is derived from local or internal assessment reporting "
                            f"and cannot be marked diagnostic: true."
                        ),
                        span=ev.span,
                        context={"evidence": ev.name, "derived_from": list(ev.derived_from)},
                    )
                )

    memo: dict[tuple[str, str], tuple[set[str], bool, bool]] = {}
    all_groups: set[str] = set()
    has_fp = False
    has_vfp = False
    for ev in assessment.evidence:
        groups, g_fp, g_vfp = _resolve_root_sources(assessment.name, ev.name, assessments, set(), memo)
        all_groups.update(groups)
        has_fp = has_fp or g_fp
        has_vfp = has_vfp or g_vfp

    return (
        LineageSummary(
            independent_groups=tuple(sorted(all_groups)),
            circular_evidence=tuple(circular),
            has_first_party=has_fp,
            has_verified_first_party=has_vfp,
        ),
        diags,
    )


def evaluate_claim_policies(
    *,
    assessment: AssessmentDecl,
    claim: ClaimDecl,
    lineage: LineageSummary,
    assessments: dict[str, AssessmentDecl],
    policies: tuple[PolicyRuleDecl, ...],
    lattices: dict[str, CompiledLattice],
) -> list[Diagnostic]:
    """Evaluate declarative prelude policy rules against one ClaimDecl."""
    diags: list[Diagnostic] = []
    conf_lat_name, conf_level = claim.confidence
    conf_lat = lattices.get(conf_lat_name)
    if conf_lat is None or not conf_lat.has_node(conf_level):
        diags.append(
            Diagnostic(
                code="UNKNOWN_LATTICE_LEVEL",
                severity="error",
                message=f"Claim '{claim.name}' references unknown confidence level '{conf_lat_name}.{conf_level}'.",
                span=claim.span,
            )
        )
        return diags

    # Resolve assumptions referenced in claim.given
    referenced_assumptions: list[tuple[str, AssumptionDecl]] = []
    if claim.given is not None:
        seen_a: set[str] = set()
        for atom in collect_atoms(claim.given):
            mod = atom.module or assessment.name
            target_asm = assessments.get(mod)
            if target_asm is None:
                continue
            for a_decl in target_asm.assumptions:
                if a_decl.name == atom.name:
                    qname = f"{mod}.{a_decl.name}"
                    if qname not in seen_a:
                        seen_a.add(qname)
                        referenced_assumptions.append((qname, a_decl))

    asm_flags = assessment.flags_dict()
    claim_flags = claim.flags_dict()
    merged_flags = {**asm_flags, **claim_flags}
    n_groups = len(lineage.independent_groups)

    for rule in policies:
        params = rule.params_dict()
        if rule.kind == "max_independent_groups_ceiling":
            target_lat = str(params.get("lattice", ""))
            if target_lat and target_lat != conf_lat_name:
                continue
            max_g = int(params.get("max_groups", 1))
            if n_groups > max_g:
                continue
            skip_if_fp = bool(params.get("exempt_first_party", False))
            if skip_if_fp and lineage.has_first_party:
                continue
            cap_level = str(params.get("max_level", ""))
            waiver_flag = params.get("waiver_flag")
            waiver_level = params.get("waiver_level")
            effective_cap = cap_level
            waived = False
            if isinstance(waiver_flag, str) and merged_flags.get(waiver_flag) is True and isinstance(waiver_level, str):
                effective_cap = waiver_level
                waived = True
            if effective_cap and conf_lat.has_node(effective_cap) and not conf_lat.leq(conf_level, effective_cap):
                reason_tail = (
                    f"even with '{waiver_flag}: true'"
                    if waived
                    else f"(pass '{waiver_flag}: true' to allow up to {conf_lat_name}.{waiver_level})"
                    if isinstance(waiver_flag, str) and isinstance(waiver_level, str)
                    else ""
                )
                diags.append(
                    Diagnostic(
                        code="CONFIDENCE_CEILING_VIOLATION",
                        severity="error",
                        message=(
                            f"Policy '{rule.name}': claim '{claim.name}' declares {conf_lat_name}.{conf_level}, "
                            f"exceeding ceiling {conf_lat_name}.{effective_cap} for {n_groups} independent "
                            f"source group(s) {list(lineage.independent_groups)} {reason_tail}".strip()
                            + "."
                        ),
                        span=claim.span,
                        context={
                            "policy": rule.name,
                            "claim": claim.name,
                            "declared": conf_level,
                            "max_allowed": effective_cap,
                            "independent_groups": list(lineage.independent_groups),
                        },
                    )
                )

        elif rule.kind == "invalidated_assumption_forbidden":
            for qname, a_decl in referenced_assumptions:
                if a_decl.status == "invalidated":
                    diags.append(
                        Diagnostic(
                            code="INVALIDATED_ASSUMPTION",
                            severity="error",
                            message=(
                                f"Policy '{rule.name}': claim '{claim.name}' depends on invalidated "
                                f"assumption '{qname}'."
                            ),
                            span=claim.span,
                            context={"policy": rule.name, "claim": claim.name, "assumption": qname},
                        )
                    )

        elif rule.kind == "high_fragility_unverified_ceiling":
            target_lat = str(params.get("lattice", ""))
            if target_lat and target_lat != conf_lat_name:
                continue
            frag_lat_name = str(params.get("fragility_lattice", ""))
            frag_min_level = str(params.get("fragility_at_least", ""))
            cap_level = str(params.get("max_level", ""))
            frag_lat = lattices.get(frag_lat_name)
            if frag_lat is None or not frag_lat.has_node(frag_min_level) or not conf_lat.has_node(cap_level):
                continue
            blocking = [
                qname
                for qname, a_decl in referenced_assumptions
                if a_decl.status == "unverified"
                and a_decl.fragility is not None
                and a_decl.fragility[0] == frag_lat_name
                and frag_lat.leq(frag_min_level, a_decl.fragility[1])
            ]
            if blocking and not conf_lat.leq(conf_level, cap_level):
                diags.append(
                    Diagnostic(
                        code="CONFIDENCE_CEILING_VIOLATION",
                        severity="error",
                        message=(
                            f"Policy '{rule.name}': claim '{claim.name}' declares {conf_lat_name}.{conf_level}, "
                            f"exceeding ceiling {conf_lat_name}.{cap_level} while depending on unverified "
                            f"{frag_lat_name}>={frag_min_level} assumption(s): {', '.join(blocking)}."
                        ),
                        span=claim.span,
                        context={
                            "policy": rule.name,
                            "claim": claim.name,
                            "declared": conf_level,
                            "max_allowed": cap_level,
                            "assumptions": blocking,
                        },
                    )
                )

    return diags
