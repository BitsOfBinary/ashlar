"""Finite poset/lattice compiler and static information-flow checker."""

from __future__ import annotations

from dataclasses import dataclass

from .ast_nodes import ClearanceEntry, ClearanceMapDecl, LatticeDecl, SourceSpan
from .diagnostics import Diagnostic


@dataclass(frozen=True)
class CompiledLattice:
    """Transitive closure of a finite partial order declared via `lattice`."""

    name: str
    nodes: tuple[str, ...]
    # reach[a] contains every node b such that a <= b
    reach: dict[str, frozenset[str]]

    def has_node(self, node: str) -> bool:
        return node in self.reach

    def leq(self, a: str, b: str) -> bool:
        if a not in self.reach or b not in self.reach:
            return False
        return b in self.reach[a]

    def join(self, a: str, b: str) -> str | None:
        """Return least upper bound (supremum) of a and b if unique."""
        if a not in self.reach or b not in self.reach:
            return None
        upper = self.reach[a] & self.reach[b]
        if not upper:
            return None
        # Minimal elements in `upper`
        mins = [u for u in upper if not any(v != u and self.leq(v, u) for v in upper)]
        if len(mins) == 1:
            return mins[0]
        return None

    def max_of(self, levels: list[str]) -> tuple[str | None, list[str]]:
        """Compute join over a list of levels; return (max_or_none, incomparable_in_maximal)."""
        valid = [lv for lv in levels if lv in self.reach]
        if not valid:
            return None, []
        cur = valid[0]
        for nxt in valid[1:]:
            j = self.join(cur, nxt)
            if j is None:
                return None, sorted({cur, nxt})
            cur = j
        return cur, []


def compile_lattice(decl: LatticeDecl) -> tuple[CompiledLattice | None, list[Diagnostic]]:
    """Compile a LatticeDecl into a transitive partial order, rejecting cycles."""
    diags: list[Diagnostic] = []
    node_list: list[str] = list(decl.nodes)
    for lo, hi in decl.edges:
        if lo not in node_list:
            node_list.append(lo)
        if hi not in node_list:
            node_list.append(hi)

    adj: dict[str, set[str]] = {n: {n} for n in node_list}
    for lo, hi in decl.edges:
        if lo == hi:
            diags.append(
                Diagnostic(
                    code="LATTICE_CYCLE",
                    severity="error",
                    message=f"Lattice '{decl.name}' contains self-cycle '{lo} < {hi}'.",
                    span=decl.span,
                )
            )
            return None, diags
        adj[lo].add(hi)

    # Warshall transitive closure
    for k in node_list:
        for i in node_list:
            if k in adj[i]:
                adj[i].update(adj[k])

    # Check anti-symmetry (strict cycle: i < j and j < i for i != j)
    for i in node_list:
        for j in node_list:
            if i != j and j in adj[i] and i in adj[j]:
                diags.append(
                    Diagnostic(
                        code="LATTICE_CYCLE",
                        severity="error",
                        message=f"Lattice '{decl.name}' contains cycle between '{i}' and '{j}'.",
                        span=decl.span,
                    )
                )
                return None, diags

    reach = {n: frozenset(adj[n]) for n in node_list}
    return CompiledLattice(name=decl.name, nodes=tuple(node_list), reach=reach), diags


def compile_clearance_map(
    decl: ClearanceMapDecl,
    lattices: dict[str, CompiledLattice],
) -> tuple[dict[str, ClearanceEntry], list[Diagnostic]]:
    """Validate and index a ClearanceMapDecl against its target lattice."""
    diags: list[Diagnostic] = []
    entries: dict[str, ClearanceEntry] = {}
    lat = lattices.get(decl.lattice_name)
    if lat is None:
        diags.append(
            Diagnostic(
                code="UNKNOWN_LATTICE",
                severity="error",
                message=f"Clearance map '{decl.name}' references unknown lattice '{decl.lattice_name}'.",
                span=decl.span,
            )
        )
        return entries, diags

    for entry in decl.entries:
        if not lat.has_node(entry.max_level):
            diags.append(
                Diagnostic(
                    code="UNKNOWN_LATTICE_LEVEL",
                    severity="error",
                    message=(
                        f"Clearance entry '{decl.name}.{entry.name}' references unknown level "
                        f"'{entry.max_level}' in lattice '{lat.name}'."
                    ),
                    span=entry.span,
                )
            )
            continue
        entries[entry.name] = entry
    return entries, diags


def check_information_flow(
    *,
    assessment_name: str,
    clearance_entry: ClearanceEntry,
    lattice: CompiledLattice,
    labeled_inputs: list[tuple[str, str, SourceSpan]],
    external_uri_inputs: list[tuple[str, bool, SourceSpan]],
) -> tuple[str | None, list[Diagnostic]]:
    """Verify every input label satisfies label <= clearance_entry.max_level."""
    diags: list[Diagnostic] = []
    seen_labels: list[str] = []
    for input_desc, label, span in labeled_inputs:
        if not lattice.has_node(label):
            diags.append(
                Diagnostic(
                    code="UNKNOWN_LATTICE_LEVEL",
                    severity="error",
                    message=f"Input '{input_desc}' uses unknown label '{label}' for lattice '{lattice.name}'.",
                    span=span,
                )
            )
            continue
        seen_labels.append(label)
        if not lattice.leq(label, clearance_entry.max_level):
            diags.append(
                Diagnostic(
                    code="LATTICE_FLOW_VIOLATION",
                    severity="error",
                    message=(
                        f"Assessment '{assessment_name}' clearance '{clearance_entry.name}' "
                        f"(max {lattice.name}.{clearance_entry.max_level}) cannot include "
                        f"'{input_desc}' labeled {lattice.name}.{label}."
                    ),
                    span=span,
                    context={
                        "assessment": assessment_name,
                        "clearance": clearance_entry.name,
                        "max_level": clearance_entry.max_level,
                        "input": input_desc,
                        "input_level": label,
                    },
                )
            )

    if clearance_entry.external_only:
        for input_desc, is_external, span in external_uri_inputs:
            if not is_external:
                diags.append(
                    Diagnostic(
                        code="EXTERNAL_CLEARANCE_URI_VIOLATION",
                        severity="error",
                        message=(
                            f"Assessment '{assessment_name}' has external-only clearance '{clearance_entry.name}' "
                            f"but includes non-external input '{input_desc}'."
                        ),
                        span=span,
                        context={
                            "assessment": assessment_name,
                            "clearance": clearance_entry.name,
                            "input": input_desc,
                        },
                    )
                )

    max_label, _ = lattice.max_of(seen_labels)
    return max_label, diags
