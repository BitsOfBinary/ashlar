"""Pure-stdlib exact rational credal interval and two-phase Simplex solver."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Sequence

from .ast_nodes import (
    AndExpr,
    AtomRef,
    BoolExpr,
    NotExpr,
    OrExpr,
    PartitionDecl,
    collect_atoms,
)

MAX_EXACT_WORLDS = 256


@dataclass(frozen=True)
class ExtRational:
    """Infinitesimal-extended rational: val + eps * epsilon (epsilon -> 0+).

    Allows exact handling of strict/half-open interval endpoints such as
    [0.40, 0.50) -> [ExtRational(2/5, 0), ExtRational(1/2, -1)].
    """

    val: Fraction
    eps: Fraction = Fraction(0)

    def __add__(self, other: ExtRational) -> ExtRational:
        return ExtRational(self.val + other.val, self.eps + other.eps)

    def __sub__(self, other: ExtRational) -> ExtRational:
        return ExtRational(self.val - other.val, self.eps - other.eps)

    def __neg__(self) -> ExtRational:
        return ExtRational(-self.val, -self.eps)

    def scale(self, factor: Fraction) -> ExtRational:
        return ExtRational(self.val * factor, self.eps * factor)

    def is_zero(self) -> bool:
        return self.val == 0 and self.eps == 0

    def _key(self) -> tuple[Fraction, Fraction]:
        return (self.val, self.eps)

    def __lt__(self, other: ExtRational) -> bool:
        return self._key() < other._key()

    def __le__(self, other: ExtRational) -> bool:
        return self._key() <= other._key()

    def __gt__(self, other: ExtRational) -> bool:
        return self._key() > other._key()

    def __ge__(self, other: ExtRational) -> bool:
        return self._key() >= other._key()

    def to_endpoint(self, is_upper: bool) -> tuple[Fraction, bool]:
        if is_upper:
            return (self.val, self.eps < 0)
        return (self.val, self.eps > 0)


ZERO_EXT = ExtRational(Fraction(0))
ONE_EXT = ExtRational(Fraction(1))


@dataclass(frozen=True)
class CredalInterval:
    """Exact rational probability interval supporting open/closed endpoints."""

    lo: Fraction
    hi: Fraction
    lo_open: bool = False
    hi_open: bool = False

    def __post_init__(self) -> None:
        if self.lo > self.hi:
            raise ValueError(f"Invalid interval: lower bound {self.lo} exceeds upper bound {self.hi}.")

    def lo_ext(self) -> ExtRational:
        return ExtRational(self.lo, Fraction(1) if self.lo_open else Fraction(0))

    def hi_ext(self) -> ExtRational:
        return ExtRational(self.hi, Fraction(-1) if self.hi_open else Fraction(0))

    def is_empty(self) -> bool:
        if self.lo > self.hi:
            return True
        if self.lo == self.hi and (self.lo_open or self.hi_open):
            return True
        return False

    def intersect(self, other: CredalInterval) -> CredalInterval | None:
        new_lo_ext = max(self.lo_ext(), other.lo_ext())
        new_hi_ext = min(self.hi_ext(), other.hi_ext())
        if new_lo_ext > new_hi_ext:
            return None
        lo_v, lo_o = new_lo_ext.to_endpoint(is_upper=False)
        hi_v, hi_o = new_hi_ext.to_endpoint(is_upper=True)
        return CredalInterval(lo_v, hi_v, lo_o, hi_o)

    def intersects(self, other: CredalInterval) -> bool:
        return self.intersect(other) is not None

    def format(self) -> str:
        lb = "(" if self.lo_open else "["
        rb = ")" if self.hi_open else "]"
        lo_s = f"{float(self.lo):.4g}"
        hi_s = f"{float(self.hi):.4g}"
        return f"{lb}{lo_s}, {hi_s}{rb}"

    def to_dict(self) -> dict[str, object]:
        return {
            "lo": float(self.lo),
            "hi": float(self.hi),
            "lo_exact": str(self.lo),
            "hi_exact": str(self.hi),
            "lo_open": self.lo_open,
            "hi_open": self.hi_open,
            "display": self.format(),
        }


def _interval_from_ext(lo: ExtRational, hi: ExtRational) -> CredalInterval:
    if lo > hi:
        raise ValueError(f"Empty extended interval: {lo} > {hi}")
    lo_v, lo_o = lo.to_endpoint(is_upper=False)
    hi_v, hi_o = hi.to_endpoint(is_upper=True)
    return CredalInterval(lo_v, hi_v, lo_o, hi_o)


@dataclass(frozen=True)
class LinearBoundsResult:
    """Result of solving exact/fallback credal probability bounds for a formula."""

    feasible: bool
    bounds: CredalInterval | None
    method: str  # "exact-simplex" | "frechet-fallback"
    world_count: int
    error: str | None = None


def eval_bool_expr(expr: BoolExpr, assignment: dict[str, bool], resolve_key) -> bool:
    if isinstance(expr, AtomRef):
        return bool(assignment.get(resolve_key(expr), False))
    if isinstance(expr, NotExpr):
        return not eval_bool_expr(expr.operand, assignment, resolve_key)
    if isinstance(expr, AndExpr):
        return eval_bool_expr(expr.left, assignment, resolve_key) and eval_bool_expr(
            expr.right, assignment, resolve_key
        )
    if isinstance(expr, OrExpr):
        return eval_bool_expr(expr.left, assignment, resolve_key) or eval_bool_expr(
            expr.right, assignment, resolve_key
        )
    # Implies: !left | right
    return (not eval_bool_expr(expr.left, assignment, resolve_key)) or eval_bool_expr(
        expr.right, assignment, resolve_key
    )


def _simplex_minimize(
    n_vars: int,
    eq_rows: list[tuple[list[Fraction], ExtRational]],
    obj: list[Fraction],
    max_iters: int = 2000,
) -> tuple[str, ExtRational | None]:
    """Solve min obj^T x subject to A x = b, x >= 0 using two-phase exact Simplex with Bland's rule.

    Returns ("optimal", value), ("infeasible", None), or ("unbounded", None).
    Note: equality constraints support ExtRational RHS values to represent strict bounds
    (<, >) exactly without floating-point epsilon heuristics.
    """
    if n_vars <= 0:
        return ("infeasible", None)

    # Normalize each row so RHS b >= 0
    rows_a: list[list[Fraction]] = []
    rows_b: list[ExtRational] = []
    for a_row, b_val in eq_rows:
        if b_val < ZERO_EXT:
            rows_a.append([-v for v in a_row])
            rows_b.append(-b_val)
        else:
            rows_a.append(list(a_row))
            rows_b.append(b_val)

    m = len(rows_a)
    if m == 0:
        return ("optimal", ZERO_EXT)

    # Add artificial variables (one per row) for Phase I
    total_cols = n_vars + m
    tableau: list[list[Fraction]] = []
    rhs: list[ExtRational] = []
    basis: list[int] = []
    for i in range(m):
        row = rows_a[i] + [Fraction(1) if j == i else Fraction(0) for j in range(m)]
        tableau.append(row)
        rhs.append(rows_b[i])
        basis.append(n_vars + i)

    def _pivot(piv_r: int, piv_c: int) -> None:
        piv_val = tableau[piv_r][piv_c]
        inv = Fraction(1) / piv_val
        p_row = tableau[piv_r]
        for j in range(len(p_row)):
            p_row[j] *= inv
        p_row[piv_c] = Fraction(1)
        rhs[piv_r] = rhs[piv_r].scale(inv)
        for i in range(m):
            if i == piv_r:
                continue
            factor = tableau[i][piv_c]
            if factor == 0:
                continue
            t_row = tableau[i]
            for j in range(len(t_row)):
                t_row[j] -= factor * p_row[j]
            t_row[piv_c] = Fraction(0)
            rhs[i] = rhs[i] - rhs[piv_r].scale(factor)
        basis[piv_r] = piv_c

    def _run_simplex(cost: list[Fraction], active_cols: int) -> tuple[str, ExtRational | None]:
        iters = 0
        while iters < max_iters:
            iters += 1
            # Compute reduced costs rc[j] = cost[j] - sum_i cost[basis[i]] * tableau[i][j]
            # Use Bland's rule: pick smallest index j with rc[j] < 0
            entering = -1
            for j in range(active_cols):
                if j in basis:
                    continue
                rc = cost[j]
                for i in range(m):
                    cb = cost[basis[i]]
                    if cb != 0 and tableau[i][j] != 0:
                        rc -= cb * tableau[i][j]
                if rc < 0:
                    entering = j
                    break
            if entering == -1:
                val = ZERO_EXT
                for i in range(m):
                    cb = cost[basis[i]]
                    if cb != 0:
                        val = val + rhs[i].scale(cb)
                return ("optimal", val)

            # Ratio test with Bland tie-breaking (smallest basic variable index)
            leaving = -1
            best_ratio: ExtRational | None = None
            for i in range(m):
                a_ij = tableau[i][entering]
                if a_ij > 0:
                    ratio = rhs[i].scale(Fraction(1) / a_ij)
                    if (
                        leaving == -1
                        or (best_ratio is not None and ratio < best_ratio)
                        or (best_ratio is not None and ratio == best_ratio and basis[i] < basis[leaving])
                    ):
                        leaving = i
                        best_ratio = ratio
            if leaving == -1:
                return ("unbounded", None)
            _pivot(leaving, entering)
        return ("infeasible", None)

    # Phase I: minimize sum of artificial variables
    phase1_cost = [Fraction(0)] * n_vars + [Fraction(1)] * m
    status1, val1 = _run_simplex(phase1_cost, total_cols)
    if status1 != "optimal" or val1 is None or val1 > ZERO_EXT:
        return ("infeasible", None)

    # Drive any degenerate artificial variables out of the basis
    for i in range(m):
        if basis[i] >= n_vars:
            pivot_col = -1
            for j in range(n_vars):
                if tableau[i][j] != 0:
                    pivot_col = j
                    break
            if pivot_col != -1:
                _pivot(i, pivot_col)

    # Drop redundant artificial rows (all zeros on real columns and RHS == 0)
    keep_indices = [i for i in range(m) if basis[i] < n_vars]
    if len(keep_indices) < m:
        tableau = [tableau[i][:n_vars] for i in keep_indices]
        rhs = [rhs[i] for i in keep_indices]
        basis = [basis[i] for i in keep_indices]
        m = len(tableau)
    else:
        tableau = [row[:n_vars] for row in tableau]

    if m == 0:
        return ("optimal", ZERO_EXT)

    # Phase II: minimize real objective over real columns only
    phase2_cost = list(obj)
    return _run_simplex(phase2_cost, n_vars)


def _build_worlds(
    partitions: list[tuple[str, ...]],
    free_atoms: list[str],
) -> tuple[list[dict[str, bool]] | None, int]:
    """Build partition-pruned truth worlds; return (None, world_count) if > MAX_EXACT_WORLDS."""
    total = 1
    for members in partitions:
        total *= max(1, len(members))
        if total > MAX_EXACT_WORLDS:
            return None, total
    for _ in free_atoms:
        total *= 2
        if total > MAX_EXACT_WORLDS:
            return None, total

    worlds: list[dict[str, bool]] = [{}]
    for members in partitions:
        next_worlds: list[dict[str, bool]] = []
        for w in worlds:
            for chosen in members:
                nw = dict(w)
                for m_name in members:
                    nw[m_name] = m_name == chosen
                next_worlds.append(nw)
        worlds = next_worlds

    for atom in free_atoms:
        next_worlds = []
        for w in worlds:
            w_f = dict(w)
            w_f[atom] = False
            w_t = dict(w)
            w_t[atom] = True
            next_worlds.append(w_f)
            next_worlds.append(w_t)
        worlds = next_worlds

    return worlds, len(worlds)


def _frechet_bounds(
    expr: BoolExpr,
    atom_bounds: dict[str, CredalInterval],
    partition_of: dict[str, tuple[str, ...]],
    resolve_key,
) -> CredalInterval:
    """Compositional Fréchet-Boole fallback bounds with basic partition exclusivity awareness."""
    if isinstance(expr, AtomRef):
        key = resolve_key(expr)
        return atom_bounds.get(key, CredalInterval(Fraction(0), Fraction(1)))
    if isinstance(expr, NotExpr):
        sub = _frechet_bounds(expr.operand, atom_bounds, partition_of, resolve_key)
        return _interval_from_ext(ONE_EXT - sub.hi_ext(), ONE_EXT - sub.lo_ext())
    if isinstance(expr, AndExpr):
        lb = _frechet_bounds(expr.left, atom_bounds, partition_of, resolve_key)
        rb = _frechet_bounds(expr.right, atom_bounds, partition_of, resolve_key)
        # Disjoint members of the same partition have P(a & b) = 0
        if isinstance(expr.left, AtomRef) and isinstance(expr.right, AtomRef):
            lk, rk = resolve_key(expr.left), resolve_key(expr.right)
            if lk != rk and lk in partition_of and partition_of[lk] == partition_of.get(rk):
                return CredalInterval(Fraction(0), Fraction(0))
        lo_ext = max(ZERO_EXT, lb.lo_ext() + rb.lo_ext() - ONE_EXT)
        hi_ext = min(lb.hi_ext(), rb.hi_ext())
        return _interval_from_ext(lo_ext, hi_ext)
    if isinstance(expr, OrExpr):
        # Collect flat disjunction of atoms from the same partition for exact complement check
        disj_atoms = _collect_disj_atoms(expr, resolve_key)
        if disj_atoms is not None and len(disj_atoms) >= 2:
            first_part = partition_of.get(disj_atoms[0])
            if first_part is not None and all(partition_of.get(a) == first_part for a in disj_atoms):
                unique_sel = set(disj_atoms)
                excluded = [m for m in first_part if m not in unique_sel]
                sum_sel_lo = ZERO_EXT
                sum_sel_hi = ZERO_EXT
                for a in unique_sel:
                    ab = atom_bounds.get(a, CredalInterval(Fraction(0), Fraction(1)))
                    sum_sel_lo = sum_sel_lo + ab.lo_ext()
                    sum_sel_hi = sum_sel_hi + ab.hi_ext()
                sum_exc_lo = ZERO_EXT
                sum_exc_hi = ZERO_EXT
                for a in excluded:
                    ab = atom_bounds.get(a, CredalInterval(Fraction(0), Fraction(1)))
                    sum_exc_lo = sum_exc_lo + ab.lo_ext()
                    sum_exc_hi = sum_exc_hi + ab.hi_ext()
                lo_ext = max(ZERO_EXT, sum_sel_lo, ONE_EXT - sum_exc_hi)
                hi_ext = min(ONE_EXT, sum_sel_hi, ONE_EXT - sum_exc_lo)
                if lo_ext <= hi_ext:
                    return _interval_from_ext(lo_ext, hi_ext)
        lb = _frechet_bounds(expr.left, atom_bounds, partition_of, resolve_key)
        rb = _frechet_bounds(expr.right, atom_bounds, partition_of, resolve_key)
        lo_ext = max(lb.lo_ext(), rb.lo_ext())
        hi_ext = min(ONE_EXT, lb.hi_ext() + rb.hi_ext())
        return _interval_from_ext(lo_ext, hi_ext)
    # Implies: !left | right
    return _frechet_bounds(OrExpr(NotExpr(expr.left, expr.span), expr.right, expr.span), atom_bounds, partition_of, resolve_key)


def _collect_disj_atoms(expr: BoolExpr, resolve_key) -> list[str] | None:
    if isinstance(expr, AtomRef):
        return [resolve_key(expr)]
    if isinstance(expr, OrExpr):
        left = _collect_disj_atoms(expr.left, resolve_key)
        right = _collect_disj_atoms(expr.right, resolve_key)
        if left is not None and right is not None:
            return left + right
    return None


def solve_formula_bounds(
    target_expr: BoolExpr | None,
    *,
    partitions: Sequence[tuple[str, ...]],
    constraints: Sequence[tuple[BoolExpr, CredalInterval]],
    resolve_key,
) -> LinearBoundsResult:
    """Compute tight feasible [min_prob, max_prob] bounds for target_expr under partitions and constraints."""
    referenced: set[str] = set()
    if target_expr is not None:
        for atom in collect_atoms(target_expr):
            referenced.add(resolve_key(atom))
    for expr, _ in constraints:
        for atom in collect_atoms(expr):
            referenced.add(resolve_key(atom))

    # Keep only partitions that touch at least one referenced atom
    active_partitions: list[tuple[str, ...]] = []
    partition_of: dict[str, tuple[str, ...]] = {}
    partition_atoms: set[str] = set()
    for members in partitions:
        if any(m in referenced for m in members):
            active_partitions.append(members)
            for m in members:
                partition_atoms.add(m)
                partition_of[m] = members

    free_atoms = sorted(referenced - partition_atoms)
    worlds, world_count = _build_worlds(active_partitions, free_atoms)

    # Atom-only interval lookup for fallback path
    atom_bounds: dict[str, CredalInterval] = {}
    for expr, iv in constraints:
        if isinstance(expr, AtomRef):
            k = resolve_key(expr)
            if k in atom_bounds:
                merged = atom_bounds[k].intersect(iv)
                if merged is None:
                    return LinearBoundsResult(
                        feasible=False,
                        bounds=None,
                        method="exact-simplex",
                        world_count=world_count,
                        error=f"Contradictory probability bounds on '{k}': {atom_bounds[k].format()} vs {iv.format()}.",
                    )
                atom_bounds[k] = merged
            else:
                atom_bounds[k] = iv

    # Verify partition sum-to-1 quick check even before Simplex
    for members in active_partitions:
        min_sum = ZERO_EXT
        max_sum = ZERO_EXT
        for m in members:
            mb = atom_bounds.get(m, CredalInterval(Fraction(0), Fraction(1)))
            min_sum = min_sum + mb.lo_ext()
            max_sum = max_sum + mb.hi_ext()
        if min_sum > ONE_EXT or max_sum < ONE_EXT:
            return LinearBoundsResult(
                feasible=False,
                bounds=None,
                method="exact-simplex",
                world_count=world_count,
                error=(
                    f"Partition {{{', '.join(members)}}} cannot sum to 1: "
                    f"sum of lower bounds={float(min_sum.val):.4g}, sum of upper bounds={float(max_sum.val):.4g}."
                ),
            )

    if worlds is None:
        if target_expr is None:
            return LinearBoundsResult(True, None, "frechet-fallback", world_count)
        fb = _frechet_bounds(target_expr, atom_bounds, partition_of, resolve_key)
        return LinearBoundsResult(True, fb, "frechet-fallback", world_count)

    n_w = len(worlds)
    # Count inequality constraints needing slack/surplus variables
    ineq_specs: list[tuple[list[int], str, ExtRational]] = []
    for expr, iv in constraints:
        indicators = [1 if eval_bool_expr(expr, w, resolve_key) else 0 for w in worlds]
        if iv.lo_ext() > ZERO_EXT:
            ineq_specs.append((indicators, ">=", iv.lo_ext()))
        if iv.hi_ext() < ONE_EXT:
            ineq_specs.append((indicators, "<=", iv.hi_ext()))

    n_slack = len(ineq_specs)
    total_vars = n_w + n_slack
    eq_rows: list[tuple[list[Fraction], ExtRational]] = []

    # Sum of world probabilities == 1
    eq_rows.append(([Fraction(1)] * n_w + [Fraction(0)] * n_slack, ONE_EXT))

    for s_idx, (indicators, op, bound) in enumerate(ineq_specs):
        row = [Fraction(v) for v in indicators] + [Fraction(0)] * n_slack
        row[n_w + s_idx] = Fraction(-1) if op == ">=" else Fraction(1)
        eq_rows.append((row, bound))

    if target_expr is None:
        zero_obj = [Fraction(0)] * total_vars
        st, _ = _simplex_minimize(total_vars, eq_rows, zero_obj)
        if st != "optimal":
            return LinearBoundsResult(
                feasible=False,
                bounds=None,
                method="exact-simplex",
                world_count=n_w,
                error="Credal probability premises are mutually infeasible (no distribution satisfies all assertions and partitions).",
            )
        return LinearBoundsResult(True, None, "exact-simplex", n_w)

    target_ind = [Fraction(1) if eval_bool_expr(target_expr, w, resolve_key) else Fraction(0) for w in worlds]
    min_obj = target_ind + [Fraction(0)] * n_slack
    max_obj = [-v for v in target_ind] + [Fraction(0)] * n_slack

    st_min, val_min = _simplex_minimize(total_vars, eq_rows, min_obj)
    if st_min != "optimal" or val_min is None:
        return LinearBoundsResult(
            feasible=False,
            bounds=None,
            method="exact-simplex",
            world_count=n_w,
            error="Credal probability premises are mutually infeasible (no distribution satisfies all assertions and partitions).",
        )
    st_max, val_max_neg = _simplex_minimize(total_vars, eq_rows, max_obj)
    if st_max != "optimal" or val_max_neg is None:
        return LinearBoundsResult(
            feasible=False,
            bounds=None,
            method="exact-simplex",
            world_count=n_w,
            error="Failed to compute upper credal probability bound.",
        )
    val_max = -val_max_neg
    if val_min < ZERO_EXT:
        val_min = ZERO_EXT
    if val_max > ONE_EXT:
        val_max = ONE_EXT
    if val_min > val_max:
        val_min = val_max
    return LinearBoundsResult(
        feasible=True,
        bounds=_interval_from_ext(val_min, val_max),
        method="exact-simplex",
        world_count=n_w,
    )


def partition_decl_to_keys(part: PartitionDecl, prefix: str) -> tuple[str, ...]:
    return tuple(f"{prefix}.{m}" for m in part.members)
