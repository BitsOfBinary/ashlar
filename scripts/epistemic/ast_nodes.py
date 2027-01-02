"""AST definitions for the domain-agnostic epistemic verification language (.epi)."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any


@dataclass(frozen=True)
class SourceSpan:
    """Source location attached to every AST node and diagnostic."""

    file: str
    line: int
    col: int

    def format(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"


@dataclass(frozen=True)
class LatticeDecl:
    """Finite partial order declaration: lattice Name { A < B, B < C }."""

    name: str
    edges: tuple[tuple[str, str], ...]
    nodes: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True)
class BandDef:
    """Named probability interval band with exact rational endpoints."""

    name: str
    lo: Fraction
    hi: Fraction
    lo_open: bool
    hi_open: bool
    span: SourceSpan


@dataclass(frozen=True)
class BandScaleDecl:
    """Named collection of probability bands: band_scale PHIA { ... }."""

    name: str
    bands: tuple[BandDef, ...]
    span: SourceSpan


@dataclass(frozen=True)
class GradeScaleDecl:
    """Enumerated source-grading codes: grade_scale Admiralty { A1, A2, ... }."""

    name: str
    grades: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True)
class ClearanceEntry:
    """Maps an output clearance label to a maximum lattice level."""

    name: str
    lattice_name: str
    max_level: str
    external_only: bool
    span: SourceSpan


@dataclass(frozen=True)
class ClearanceMapDecl:
    """Named clearance policy mapping onto a lattice: clearance_map Clearance on TLP { ... }."""

    name: str
    lattice_name: str
    entries: tuple[ClearanceEntry, ...]
    span: SourceSpan


@dataclass(frozen=True)
class PolicyRuleDecl:
    """Declarative verification policy rule defined in a prelude."""

    name: str
    kind: str
    params: tuple[tuple[str, Any], ...]
    span: SourceSpan

    def params_dict(self) -> dict[str, Any]:
        return dict(self.params)


@dataclass(frozen=True)
class ImportDecl:
    """Prelude import declaration: import cti."""

    name: str
    span: SourceSpan


@dataclass(frozen=True)
class UseDecl:
    """Upstream assessment dependency: use ASM_2026_002."""

    assessment_name: str
    span: SourceSpan


@dataclass(frozen=True)
class BandOrIntervalRef:
    """Either a qualified scale band reference (PHIA.likely) or literal interval [lo, hi]."""

    scale: str | None = None
    band: str | None = None
    lo: Fraction | None = None
    hi: Fraction | None = None
    lo_open: bool = False
    hi_open: bool = False
    span: SourceSpan = field(default_factory=lambda: SourceSpan("<unknown>", 1, 1))

    @property
    def is_literal(self) -> bool:
        return self.scale is None

    def format(self) -> str:
        if self.scale is not None and self.band is not None:
            return f"{self.scale}.{self.band}"
        lb = "(" if self.lo_open else "["
        rb = ")" if self.hi_open else "]"
        lo_s = f"{float(self.lo):.4g}" if self.lo is not None else "?"
        hi_s = f"{float(self.hi):.4g}" if self.hi is not None else "?"
        return f"{lb}{lo_s}, {hi_s}{rb}"


# Boolean proposition expressions


@dataclass(frozen=True)
class AtomRef:
    """Reference to a local or imported hypothesis or assumption atom."""

    module: str | None
    name: str
    span: SourceSpan

    def qualified(self) -> str:
        return f"{self.module}.{self.name}" if self.module else self.name


@dataclass(frozen=True)
class NotExpr:
    operand: BoolExpr
    span: SourceSpan


@dataclass(frozen=True)
class AndExpr:
    left: BoolExpr
    right: BoolExpr
    span: SourceSpan


@dataclass(frozen=True)
class OrExpr:
    left: BoolExpr
    right: BoolExpr
    span: SourceSpan


@dataclass(frozen=True)
class ImpliesExpr:
    left: BoolExpr
    right: BoolExpr
    span: SourceSpan


BoolExpr = AtomRef | NotExpr | AndExpr | OrExpr | ImpliesExpr


def collect_atoms(expr: BoolExpr) -> list[AtomRef]:
    """Return all AtomRef nodes in left-to-right order."""
    out: list[AtomRef] = []

    def _walk(node: BoolExpr) -> None:
        if isinstance(node, AtomRef):
            out.append(node)
        elif isinstance(node, NotExpr):
            _walk(node.operand)
        elif isinstance(node, (AndExpr, OrExpr, ImpliesExpr)):
            _walk(node.left)
            _walk(node.right)

    _walk(expr)
    return out


def format_bool_expr(expr: BoolExpr) -> str:
    """Render a BoolExpr cleanly with minimal parentheses."""
    if isinstance(expr, AtomRef):
        return expr.qualified()
    if isinstance(expr, NotExpr):
        if isinstance(expr.operand, AtomRef):
            return f"!{format_bool_expr(expr.operand)}"
        return f"!({format_bool_expr(expr.operand)})"
    if isinstance(expr, AndExpr):
        lp = format_bool_expr(expr.left)
        rp = format_bool_expr(expr.right)
        if isinstance(expr.left, (OrExpr, ImpliesExpr)):
            lp = f"({lp})"
        if isinstance(expr.right, (OrExpr, ImpliesExpr)):
            rp = f"({rp})"
        return f"{lp} & {rp}"
    if isinstance(expr, OrExpr):
        lp = format_bool_expr(expr.left)
        rp = format_bool_expr(expr.right)
        if isinstance(expr.left, ImpliesExpr):
            lp = f"({lp})"
        if isinstance(expr.right, ImpliesExpr):
            rp = f"({rp})"
        return f"{lp} | {rp}"
    return f"({format_bool_expr(expr.left)} -> {format_bool_expr(expr.right)})"


@dataclass(frozen=True)
class SourceDecl:
    name: str
    group: str | None
    first_party: bool
    baseline_only: bool
    span: SourceSpan


@dataclass(frozen=True)
class EvidenceDecl:
    name: str
    source_name: str
    grade: tuple[str, str] | None
    tlp: tuple[str, str] | None
    time_expr: str | None
    reported_at: str | None
    derived_from: tuple[str, ...]
    verified: bool
    diagnostic: bool
    external_uri: bool
    span: SourceSpan


@dataclass(frozen=True)
class EventDecl:
    name: str
    time_expr: str
    reported_at: str | None
    evidence_refs: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True)
class TemporalConstraintDecl:
    left_event: str
    relation: str  # precedes | before | overlaps | within_before
    right_event: str
    min_seconds: int | None
    max_seconds: int | None
    span: SourceSpan


@dataclass(frozen=True)
class WhenTemporalBlock:
    guard_ref: str
    constraints: tuple[TemporalConstraintDecl, ...]
    span: SourceSpan


@dataclass(frozen=True)
class PartitionDecl:
    name: str
    members: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True)
class HypothesisDecl:
    name: str
    prob_ref: BandOrIntervalRef | None
    span: SourceSpan


@dataclass(frozen=True)
class AssumptionDecl:
    name: str
    prob_ref: BandOrIntervalRef | None
    fragility: tuple[str, str] | None
    status: str  # unverified | validated | challenged | invalidated
    description: str | None
    span: SourceSpan


@dataclass(frozen=True)
class ProbAssertDecl:
    expr: BoolExpr
    target: BandOrIntervalRef
    span: SourceSpan


@dataclass(frozen=True)
class ClaimDecl:
    name: str
    given: BoolExpr | None
    prob: BandOrIntervalRef
    confidence: tuple[str, str]
    tested_ids: tuple[str, ...]
    flags: tuple[tuple[str, Any], ...]
    description: str | None
    span: SourceSpan

    def flags_dict(self) -> dict[str, Any]:
        return dict(self.flags)


@dataclass(frozen=True)
class HaltGapDecl:
    name: str
    resolves: tuple[str, ...]
    description: str | None
    span: SourceSpan


@dataclass(frozen=True)
class AssessmentDecl:
    name: str
    external_id: str | None
    clearance: tuple[str, str] | None
    flags: tuple[tuple[str, Any], ...]
    sources: tuple[SourceDecl, ...]
    evidence: tuple[EvidenceDecl, ...]
    events: tuple[EventDecl, ...]
    constraints: tuple[TemporalConstraintDecl, ...]
    when_blocks: tuple[WhenTemporalBlock, ...]
    partitions: tuple[PartitionDecl, ...]
    hypotheses: tuple[HypothesisDecl, ...]
    assumptions: tuple[AssumptionDecl, ...]
    prob_asserts: tuple[ProbAssertDecl, ...]
    claims: tuple[ClaimDecl, ...]
    halt_gaps: tuple[HaltGapDecl, ...]
    span: SourceSpan

    def flags_dict(self) -> dict[str, Any]:
        return dict(self.flags)


@dataclass(frozen=True)
class Program:
    """Parsed .epi file (prelude declarations, imports, and/or assessments)."""

    filename: str
    imports: tuple[ImportDecl, ...]
    uses: tuple[UseDecl, ...]
    lattices: tuple[LatticeDecl, ...]
    band_scales: tuple[BandScaleDecl, ...]
    grade_scales: tuple[GradeScaleDecl, ...]
    clearance_maps: tuple[ClearanceMapDecl, ...]
    policies: tuple[PolicyRuleDecl, ...]
    assessments: tuple[AssessmentDecl, ...]
