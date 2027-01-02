"""Verifier orchestrating all 4 formal pillars for epistemic (.epi) programs."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Sequence

from .ast_nodes import (
    AssessmentDecl,
    AtomRef,
    BandDef,
    BandOrIntervalRef,
    BoolExpr,
    ClearanceEntry,
    PolicyRuleDecl,
    Program,
    SourceSpan,
    collect_atoms,
    format_bool_expr,
)
from .credal import CredalInterval, solve_formula_bounds
from .diagnostics import Diagnostic
from .lattice import (
    CompiledLattice,
    check_information_flow,
    compile_clearance_map,
    compile_lattice,
)
from .lineage import (
    analyze_assessment_lineage,
    detect_lineage_cycles,
    evaluate_claim_policies,
)
from .parser import ModuleLoader, ParseError
from .temporal import check_assessment_temporal


@dataclass(frozen=True)
class AssessmentProofSummary:
    """Verified epistemic properties for a single assessment."""

    assessment_name: str
    external_id: str | None
    independent_groups: tuple[str, ...]
    has_first_party: bool
    circular_evidence: tuple[str, ...]
    max_label: str | None
    temporal_consistent: bool
    refuted_temporal_guards: tuple[str, ...]
    halted: bool
    claim_bounds: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment_name": self.assessment_name,
            "external_id": self.external_id,
            "independent_groups": list(self.independent_groups),
            "has_first_party": self.has_first_party,
            "circular_evidence": list(self.circular_evidence),
            "max_label": self.max_label,
            "temporal_consistent": self.temporal_consistent,
            "refuted_temporal_guards": list(self.refuted_temporal_guards),
            "halted": self.halted,
            "claim_bounds": self.claim_bounds,
        }


@dataclass
class VerificationReport:
    """Complete result returned by verify_program."""

    ok: bool
    errors: list[Diagnostic] = field(default_factory=list)
    warnings: list[Diagnostic] = field(default_factory=list)
    summaries: dict[str, AssessmentProofSummary] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "assessments": {k: v.to_dict() for k, v in self.summaries.items()},
        }

    def format_text(self) -> str:
        lines: list[str] = []
        status = "OK" if self.ok else "FAILED"
        lines.append(
            f"Verification {status}: {len(self.summaries)} assessment(s), "
            f"{len(self.errors)} error(s), {len(self.warnings)} warning(s)."
        )
        for name, summary in self.summaries.items():
            tag = " [halted: collection-gap]" if summary.halted else ""
            grps = ", ".join(summary.independent_groups) or "none"
            lines.append(f"  - {name}{tag}: independent_groups=[{grps}], max_label={summary.max_label or '-'}")
            for cname, cb in summary.claim_bounds.items():
                lines.append(
                    f"      claim {cname}: claimed={cb['claimed']}, "
                    f"feasible={cb['feasible_bounds']} ({cb['method']})"
                )
        for err in self.errors:
            lines.append(f"  {err.format()}")
        for warn in self.warnings:
            lines.append(f"  {warn.format()}")
        return "\n".join(lines)


def _resolve_band(
    ref: BandOrIntervalRef,
    band_scales: dict[str, dict[str, BandDef]],
    span: SourceSpan,
) -> tuple[CredalInterval | None, Diagnostic | None]:
    if ref.is_literal:
        if ref.lo is None or ref.hi is None:
            return None, Diagnostic("INVALID_INTERVAL", "error", f"Incomplete interval literal '{ref.format()}'.", span)
        return CredalInterval(ref.lo, ref.hi, ref.lo_open, ref.hi_open), None
    assert ref.scale is not None and ref.band is not None
    scale_map = band_scales.get(ref.scale)
    if scale_map is None:
        return None, Diagnostic("UNKNOWN_BAND_SCALE", "error", f"Unknown band scale '{ref.scale}'.", span)
    bdef = scale_map.get(ref.band)
    if bdef is None:
        return None, Diagnostic("UNKNOWN_BAND", "error", f"Unknown band '{ref.scale}.{ref.band}'.", span)
    return CredalInterval(bdef.lo, bdef.hi, bdef.lo_open, bdef.hi_open), None


def _collect_all_programs(
    root: Program,
    loader: ModuleLoader,
    errors: list[Diagnostic],
) -> tuple[list[Program], dict[str, AssessmentDecl]]:
    preludes: list[Program] = []
    seen_preludes: set[str] = set()
    assessments: dict[str, AssessmentDecl] = {}
    visiting_asm: set[str] = set()
    visited_progs: set[int] = set()

    def _visit_prog(prog: Program, is_root: bool = False) -> None:
        pid = id(prog)
        if pid in visited_progs:
            return
        visited_progs.add(pid)
        for imp in prog.imports:
            if imp.name not in seen_preludes:
                try:
                    p_prog = loader.resolve_prelude(imp.name, imp.span)
                except (FileNotFoundError, ParseError, ValueError) as exc:
                    errors.append(Diagnostic("IMPORT_ERROR", "error", str(exc), imp.span))
                    continue
                seen_preludes.add(imp.name)
                _visit_prog(p_prog)
                preludes.append(p_prog)
        for use in prog.uses:
            if use.assessment_name in assessments:
                continue
            try:
                u_prog = loader.resolve_assessment(use.assessment_name, use.span, visiting_asm)
            except (FileNotFoundError, ParseError, ValueError) as exc:
                errors.append(Diagnostic("USE_ERROR", "error", str(exc), use.span))
                continue
            visiting_asm.add(use.assessment_name)
            _visit_prog(u_prog)
            visiting_asm.discard(use.assessment_name)
        for asm in prog.assessments:
            if asm.name in assessments and not is_root:
                continue
            assessments[asm.name] = asm

    _visit_prog(root, is_root=True)
    if root.lattices or root.band_scales or root.grade_scales or root.clearance_maps or root.policies:
        preludes.append(root)
    return preludes, assessments


def _collect_referenced_upstream_assessments(asm: AssessmentDecl, known: dict[str, AssessmentDecl]) -> set[str]:
    upstream: set[str] = set()
    for ev in asm.evidence:
        for dref in ev.derived_from:
            if "." in dref:
                mod = dref.split(".", 1)[0]
                if mod in known and mod != asm.name:
                    upstream.add(mod)
            elif dref in known and dref != asm.name:
                upstream.add(dref)
    for pa in asm.prob_asserts:
        for atom in collect_atoms(pa.expr):
            if atom.module and atom.module in known and atom.module != asm.name:
                upstream.add(atom.module)
    for cl in asm.claims:
        if cl.given is not None:
            for atom in collect_atoms(cl.given):
                if atom.module and atom.module in known and atom.module != asm.name:
                    upstream.add(atom.module)
    return upstream


def verify_program(
    program: Program,
    *,
    search_paths: Sequence[Path] = (),
    virtual_resolver: Callable[[str], Program | None] | None = None,
) -> VerificationReport:
    """Resolve imports/uses and verify a Program across all 4 formal epistemic pillars."""
    errors: list[Diagnostic] = []
    warnings: list[Diagnostic] = []

    loader = ModuleLoader(search_paths=search_paths, virtual_resolver=virtual_resolver)
    preludes, all_assessments = _collect_all_programs(program, loader, errors)

    # Compile lattices, band scales, grade scales, clearance maps, policies
    lattices: dict[str, CompiledLattice] = {}
    band_scales: dict[str, dict[str, BandDef]] = {}
    grade_scales: dict[str, set[str]] = {}
    clearance_maps: dict[str, tuple[str, dict[str, ClearanceEntry]]] = {}
    policies: list[PolicyRuleDecl] = []

    for p in preludes:
        for l_decl in p.lattices:
            compiled, l_diags = compile_lattice(l_decl)
            errors.extend(l_diags)
            if compiled is not None:
                lattices[compiled.name] = compiled
        for b_decl in p.band_scales:
            band_scales[b_decl.name] = {b.name: b for b in b_decl.bands}
        for g_decl in p.grade_scales:
            grade_scales[g_decl.name] = set(g_decl.grades)
        for p_rule in p.policies:
            policies.append(p_rule)

    for p in preludes:
        for c_decl in p.clearance_maps:
            entries, c_diags = compile_clearance_map(c_decl, lattices)
            errors.extend(c_diags)
            clearance_maps[c_decl.name] = (c_decl.lattice_name, entries)

    policy_tuple = tuple(policies)

    # Pillar 2 (global): cross-assessment derived_from cycle check
    errors.extend(detect_lineage_cycles(all_assessments))

    # Build global partition & atom registry for cross-assessment credal reasoning
    all_partitions: list[tuple[str, ...]] = []
    global_atoms: set[str] = set()
    global_constraints: list[tuple[str, BoolExpr, CredalInterval, SourceSpan]] = []

    for asm_name, asm in all_assessments.items():
        for part in asm.partitions:
            keys = tuple(f"{asm_name}.{m}" for m in part.members)
            all_partitions.append(keys)
            global_atoms.update(keys)
        for hyp in asm.hypotheses:
            key = f"{asm_name}.{hyp.name}"
            global_atoms.add(key)
            if hyp.prob_ref is not None:
                iv, d_err = _resolve_band(hyp.prob_ref, band_scales, hyp.span)
                if d_err is not None:
                    errors.append(d_err)
                elif iv is not None:
                    global_constraints.append((asm_name, AtomRef(asm_name, hyp.name, hyp.span), iv, hyp.span))
        for assum in asm.assumptions:
            key = f"{asm_name}.{assum.name}"
            global_atoms.add(key)
            if assum.prob_ref is not None:
                iv, d_err = _resolve_band(assum.prob_ref, band_scales, assum.span)
                if d_err is not None:
                    errors.append(d_err)
                elif iv is not None:
                    global_constraints.append((asm_name, AtomRef(asm_name, assum.name, assum.span), iv, assum.span))
        for pa in asm.prob_asserts:
            iv, d_err = _resolve_band(pa.target, band_scales, pa.span)
            if d_err is not None:
                errors.append(d_err)
            elif iv is not None:
                global_constraints.append((asm_name, pa.expr, iv, pa.span))

    # Verify each assessment declared in the root program
    summaries: dict[str, AssessmentProofSummary] = {}
    root_asm_names = [a.name for a in program.assessments]

    for asm_name in root_asm_names:
        asm = all_assessments[asm_name]
        lineage, lin_diags = analyze_assessment_lineage(asm, all_assessments, policy_tuple)
        for d in lin_diags:
            (errors if d.severity == "error" else warnings).append(d)

        # Validate grade scales on evidence
        for ev in asm.evidence:
            if ev.grade is not None:
                g_scale, g_code = ev.grade
                if g_scale not in grade_scales:
                    errors.append(Diagnostic("UNKNOWN_GRADE_SCALE", "error", f"Unknown grade scale '{g_scale}'.", ev.span))
                elif g_code not in grade_scales[g_scale]:
                    errors.append(
                        Diagnostic("UNKNOWN_GRADE", "error", f"Unknown grade '{g_scale}.{g_code}'.", ev.span)
                    )

        # Pillar 4: information-flow lattice check (local + transitive upstream imports)
        max_label: str | None = None
        if asm.clearance is not None:
            cmap_name, centry_name = asm.clearance
            cmap = clearance_maps.get(cmap_name)
            if cmap is None:
                errors.append(
                    Diagnostic("UNKNOWN_CLEARANCE_MAP", "error", f"Unknown clearance map '{cmap_name}'.", asm.span)
                )
            else:
                lat_name, entries = cmap
                entry = entries.get(centry_name)
                lat = lattices.get(lat_name)
                if entry is None:
                    errors.append(
                        Diagnostic(
                            "UNKNOWN_CLEARANCE",
                            "error",
                            f"Unknown clearance '{cmap_name}.{centry_name}'.",
                            asm.span,
                        )
                    )
                elif lat is not None:
                    target_lat: CompiledLattice = lat
                    labeled_inputs: list[tuple[str, str, SourceSpan]] = []
                    ext_inputs: list[tuple[str, bool, SourceSpan]] = []
                    visited_up: set[str] = set()

                    def _gather_flow(cur_asm: AssessmentDecl, via_prefix: str) -> None:
                        if cur_asm.name in visited_up:
                            return
                        visited_up.add(cur_asm.name)
                        for ev in cur_asm.evidence:
                            desc = f"{via_prefix}{ev.name}"
                            if ev.tlp is not None and ev.tlp[0] == target_lat.name:
                                labeled_inputs.append((desc, ev.tlp[1], ev.span))
                            elif ev.tlp is not None and ev.tlp[0] != target_lat.name:
                                errors.append(
                                    Diagnostic(
                                        "LATTICE_MISMATCH",
                                        "error",
                                        f"Evidence '{desc}' uses lattice '{ev.tlp[0]}', expected '{target_lat.name}'.",
                                        ev.span,
                                    )
                                )
                            ext_inputs.append((desc, ev.external_uri, ev.span))
                        for up_name in sorted(_collect_referenced_upstream_assessments(cur_asm, all_assessments)):
                            _gather_flow(all_assessments[up_name], via_prefix=f"{up_name}.")

                    _gather_flow(asm, via_prefix="")
                    max_label, flow_diags = check_information_flow(
                        assessment_name=asm.name,
                        clearance_entry=entry,
                        lattice=target_lat,
                        labeled_inputs=labeled_inputs,
                        external_uri_inputs=ext_inputs,
                    )
                    errors.extend(flow_diags)
        else:
            # Still compute max TLP label if evidence carries labels from a single lattice
            for ev in asm.evidence:
                if ev.tlp is not None and ev.tlp[0] in lattices:
                    lat = lattices[ev.tlp[0]]
                    labels = [e.tlp[1] for e in asm.evidence if e.tlp is not None and e.tlp[0] == lat.name]
                    max_label, _ = lat.max_of(labels)
                    break

        # Gather active atoms referenced by claims for conditional temporal checks
        active_claim_atoms: set[str] = set()
        for cl in asm.claims:
            if cl.given is not None:
                for atom in collect_atoms(cl.given):
                    active_claim_atoms.add(f"{atom.module or asm.name}.{atom.name}")
                    active_claim_atoms.add(atom.name)

        # Pillar 3: temporal STN alibi check
        temp_ok, refuted_guards, temp_diags = check_assessment_temporal(asm, active_claim_atoms)
        for d in temp_diags:
            (errors if d.severity == "error" else warnings).append(d)

        # Pillar 1: credal probability & premise satisfiability check
        def _make_resolver(owner_asm: str) -> Callable[[AtomRef], str]:
            def _res(atom: AtomRef) -> str:
                return f"{atom.module}.{atom.name}" if atom.module else f"{owner_asm}.{atom.name}"

            return _res

        # Scope constraints to this assessment + any upstream assessments it references
        relevant_asms = {asm.name} | _collect_referenced_upstream_assessments(asm, all_assessments)
        # Transitively expand upstream dependencies
        frontier = list(relevant_asms)
        while frontier:
            cur = frontier.pop()
            if cur not in all_assessments:
                continue
            for up in _collect_referenced_upstream_assessments(all_assessments[cur], all_assessments):
                if up not in relevant_asms:
                    relevant_asms.add(up)
                    frontier.append(up)

        scoped_constraints: list[tuple[BoolExpr, CredalInterval]] = []
        for owner, c_expr, c_iv, c_span in global_constraints:
            if owner not in relevant_asms:
                continue
            norm_expr = _qualify_expr(c_expr, owner)
            # Validate atom existence
            for atom in collect_atoms(norm_expr):
                qkey = f"{atom.module}.{atom.name}"
                if qkey not in global_atoms:
                    errors.append(
                        Diagnostic("UNKNOWN_ATOM", "error", f"Unknown hypothesis or assumption '{qkey}'.", c_span)
                    )
            scoped_constraints.append((norm_expr, c_iv))

        # Check premise feasibility even when assessment has halt_gaps and zero claims
        claim_bounds_map: dict[str, dict[str, Any]] = {}
        root_resolver = _make_resolver(asm.name)

        if not asm.claims:
            feas_res = solve_formula_bounds(
                None,
                partitions=all_partitions,
                constraints=scoped_constraints,
                resolve_key=root_resolver,
            )
            if not feas_res.feasible and feas_res.error:
                errors.append(Diagnostic("CREDAL_PREMISE_UNSAT", "error", feas_res.error, asm.span))

        for cl in asm.claims:
            # Pillar 2 (claim-level policy ceilings)
            pol_diags = evaluate_claim_policies(
                assessment=asm,
                claim=cl,
                lineage=lineage,
                assessments=all_assessments,
                policies=policy_tuple,
                lattices=lattices,
            )
            for d in pol_diags:
                (errors if d.severity == "error" else warnings).append(d)

            target_iv, t_err = _resolve_band(cl.prob, band_scales, cl.span)
            if t_err is not None or target_iv is None:
                if t_err is not None:
                    errors.append(t_err)
                continue

            if cl.given is None:
                claim_bounds_map[cl.name] = {
                    "claimed": cl.prob.format(),
                    "claimed_interval": target_iv.to_dict(),
                    "feasible_bounds": "[0, 1]",
                    "method": "unconstrained",
                    "formula": None,
                }
                continue

            norm_given = _qualify_expr(cl.given, asm.name)
            unknown_found = False
            for atom in collect_atoms(norm_given):
                qkey = f"{atom.module}.{atom.name}"
                if qkey not in global_atoms:
                    errors.append(
                        Diagnostic("UNKNOWN_ATOM", "error", f"Claim '{cl.name}' references unknown atom '{qkey}'.", atom.span)
                    )
                    unknown_found = True
            if unknown_found:
                continue

            res = solve_formula_bounds(
                norm_given,
                partitions=all_partitions,
                constraints=scoped_constraints,
                resolve_key=root_resolver,
            )
            if not res.feasible or res.bounds is None:
                errors.append(
                    Diagnostic(
                        "CREDAL_PREMISE_UNSAT",
                        "error",
                        res.error or f"Credal premises for claim '{cl.name}' are unsatisfiable.",
                        cl.span,
                    )
                )
                continue

            feas_iv = res.bounds
            claim_bounds_map[cl.name] = {
                "claimed": cl.prob.format(),
                "claimed_interval": target_iv.to_dict(),
                "feasible_bounds": feas_iv.format(),
                "feasible_interval": feas_iv.to_dict(),
                "method": res.method,
                "world_count": res.world_count,
                "formula": format_bool_expr(cl.given),
            }
            if not feas_iv.intersects(target_iv):
                if target_iv.lo_ext() > feas_iv.hi_ext():
                    errors.append(
                        Diagnostic(
                            code="CREDAL_UPPER_BOUND",
                            severity="error",
                            message=(
                                f"Claim '{cl.name}' asserts {cl.prob.format()} {target_iv.format()}, "
                                f"but '{format_bool_expr(cl.given)}' has maximum feasible probability "
                                f"{feas_iv.format()}."
                            ),
                            span=cl.span,
                            context={
                                "claim": cl.name,
                                "claimed": target_iv.to_dict(),
                                "feasible": feas_iv.to_dict(),
                                "formula": format_bool_expr(cl.given),
                            },
                        )
                    )
                else:
                    errors.append(
                        Diagnostic(
                            code="CREDAL_LOWER_BOUND",
                            severity="error",
                            message=(
                                f"Claim '{cl.name}' asserts {cl.prob.format()} {target_iv.format()}, "
                                f"but '{format_bool_expr(cl.given)}' has minimum feasible probability "
                                f"{feas_iv.format()}."
                            ),
                            span=cl.span,
                            context={
                                "claim": cl.name,
                                "claimed": target_iv.to_dict(),
                                "feasible": feas_iv.to_dict(),
                                "formula": format_bool_expr(cl.given),
                            },
                        )
                    )

        # Ensure halt_gap does not coexist with active claims
        if asm.halt_gaps and asm.claims:
            warnings.append(
                Diagnostic(
                    code="HALT_WITH_ACTIVE_CLAIM",
                    severity="warning",
                    message=(
                        f"Assessment '{asm.name}' declares both halt_gap and active claim(s); "
                        f"blocking collection-gaps should halt without active claims."
                    ),
                    span=asm.halt_gaps[0].span,
                )
            )

        summaries[asm.name] = AssessmentProofSummary(
            assessment_name=asm.name,
            external_id=asm.external_id,
            independent_groups=lineage.independent_groups,
            has_first_party=lineage.has_first_party,
            circular_evidence=lineage.circular_evidence,
            max_label=max_label,
            temporal_consistent=temp_ok,
            refuted_temporal_guards=tuple(refuted_guards),
            halted=bool(asm.halt_gaps and not asm.claims),
            claim_bounds=claim_bounds_map,
        )

    return VerificationReport(
        ok=(len(errors) == 0),
        errors=errors,
        warnings=warnings,
        summaries=summaries,
    )


def _qualify_expr(expr: BoolExpr, owner: str) -> BoolExpr:
    from .ast_nodes import AndExpr, ImpliesExpr, NotExpr, OrExpr

    if isinstance(expr, AtomRef):
        return AtomRef(module=expr.module or owner, name=expr.name, span=expr.span)
    if isinstance(expr, NotExpr):
        return NotExpr(operand=_qualify_expr(expr.operand, owner), span=expr.span)
    if isinstance(expr, AndExpr):
        return AndExpr(
            left=_qualify_expr(expr.left, owner),
            right=_qualify_expr(expr.right, owner),
            span=expr.span,
        )
    if isinstance(expr, OrExpr):
        return OrExpr(
            left=_qualify_expr(expr.left, owner),
            right=_qualify_expr(expr.right, owner),
            span=expr.span,
        )
    return ImpliesExpr(
        left=_qualify_expr(expr.left, owner),
        right=_qualify_expr(expr.right, owner),
        span=expr.span,
    )


# Helper re-export for zero-float convenience
def interval_from_bounds(lo: str | float, hi: str | float, lo_open: bool = False, hi_open: bool = False) -> CredalInterval:
    return CredalInterval(Fraction(str(lo)), Fraction(str(hi)), lo_open, hi_open)
