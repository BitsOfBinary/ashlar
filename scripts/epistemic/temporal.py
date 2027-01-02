"""Fuzzy ISO temporal interval parser and Simple Temporal Network (STN) solver."""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .ast_nodes import AssessmentDecl, SourceSpan, TemporalConstraintDecl
from .diagnostics import Diagnostic

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_INF = 10**18  # Larger than any realistic epoch-second delta

_ISO_DT_RE = re.compile(
    r"^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])"
    r"T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.\d+)?)?"
    r"(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?$"
)
_ISO_DAY_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$")
_ISO_MONTH_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")
_ISO_QUARTER_RE = re.compile(r"^(\d{4})-Q([1-4])$")
_ISO_YEAR_RE = re.compile(r"^(\d{4})$")


def _to_epoch_sec(dt: datetime) -> int:
    return int((dt - _EPOCH).total_seconds())


def _parse_single_time(token: str, span: SourceSpan) -> tuple[int, int]:
    """Parse one ISO-8601 prefix/quarter/datetime into exact UTC epoch-second bounds [lo, hi]."""
    raw = token.strip()
    m_dt = _ISO_DT_RE.fullmatch(raw)
    if m_dt:
        norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        norm = re.sub(r"\.(\d+)", lambda fm: "." + fm.group(1)[:6].ljust(6, "0"), norm)
        try:
            dt = datetime.fromisoformat(norm)
        except ValueError as exc:
            raise ValueError(f"{span.format()}: Invalid calendar datetime '{raw}'.") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        sec = _to_epoch_sec(dt)
        return (sec, sec)

    m_day = _ISO_DAY_RE.fullmatch(raw)
    if m_day:
        y, mo, d = int(m_day.group(1)), int(m_day.group(2)), int(m_day.group(3))
        try:
            lo = datetime(y, mo, d, 0, 0, 0, tzinfo=timezone.utc)
            hi = datetime(y, mo, d, 23, 59, 59, tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"{span.format()}: Invalid calendar date '{raw}'.") from exc
        return (_to_epoch_sec(lo), _to_epoch_sec(hi))

    m_q = _ISO_QUARTER_RE.fullmatch(raw)
    if m_q:
        y, q = int(m_q.group(1)), int(m_q.group(2))
        start_m = (q - 1) * 3 + 1
        end_m = start_m + 2
        last_d = calendar.monthrange(y, end_m)[1]
        lo = datetime(y, start_m, 1, 0, 0, 0, tzinfo=timezone.utc)
        hi = datetime(y, end_m, last_d, 23, 59, 59, tzinfo=timezone.utc)
        return (_to_epoch_sec(lo), _to_epoch_sec(hi))

    m_mo = _ISO_MONTH_RE.fullmatch(raw)
    if m_mo:
        y, mo = int(m_mo.group(1)), int(m_mo.group(2))
        last_d = calendar.monthrange(y, mo)[1]
        lo = datetime(y, mo, 1, 0, 0, 0, tzinfo=timezone.utc)
        hi = datetime(y, mo, last_d, 23, 59, 59, tzinfo=timezone.utc)
        return (_to_epoch_sec(lo), _to_epoch_sec(hi))

    m_y = _ISO_YEAR_RE.fullmatch(raw)
    if m_y:
        y = int(m_y.group(1))
        lo = datetime(y, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        hi = datetime(y, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
        return (_to_epoch_sec(lo), _to_epoch_sec(hi))

    raise ValueError(f"{span.format()}: Unsupported temporal literal '{raw}'.")


def parse_time_window(expr: str, span: SourceSpan) -> tuple[int, int]:
    """Parse an ISO date/quarter/datetime or 'start..end' window into UTC epoch seconds [lo, hi]."""
    text = expr.strip()
    if ".." in text:
        parts = text.split("..")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            raise ValueError(f"{span.format()}: Invalid time range '{expr}'; expected 'start..end'.")
        lo_a, _ = _parse_single_time(parts[0], span)
        _, hi_b = _parse_single_time(parts[1], span)
        if hi_b < lo_a:
            raise ValueError(f"{span.format()}: Time range end precedes start in '{expr}'.")
        return (lo_a, hi_b)
    return _parse_single_time(text, span)


@dataclass
class _STNEdge:
    src: int
    dst: int
    weight: int  # represents: x[dst] - x[src] <= weight
    label: str


class SimpleTemporalNetwork:
    """Integer difference-bound STN solved with Floyd-Warshall negative-cycle detection."""

    def __init__(self) -> None:
        self.nodes: list[str] = ["EPOCH"]
        self.node_idx: dict[str, int] = {"EPOCH": 0}
        self.edges: list[_STNEdge] = []

    def ensure_node(self, name: str) -> int:
        idx = self.node_idx.get(name)
        if idx is None:
            idx = len(self.nodes)
            self.nodes.append(name)
            self.node_idx[name] = idx
        return idx

    def add_diff(self, dst_name: str, src_name: str, weight: int, label: str) -> None:
        """Add constraint: dst - src <= weight."""
        u = self.ensure_node(src_name)
        v = self.ensure_node(dst_name)
        self.edges.append(_STNEdge(src=u, dst=v, weight=weight, label=label))

    def add_event_window(self, name: str, lo: int, hi: int, label: str) -> None:
        s = f"{name}.start"
        e = f"{name}.end"
        # lo <= s <= e <= hi
        self.add_diff(s, "EPOCH", hi, f"{label} (start <= {hi})")
        self.add_diff("EPOCH", s, -lo, f"{label} (start >= {lo})")
        self.add_diff(e, "EPOCH", hi, f"{label} (end <= {hi})")
        self.add_diff("EPOCH", e, -lo, f"{label} (end >= {lo})")
        self.add_diff(s, e, 0, f"{label} (start <= end)")

    def add_relation(self, cons: TemporalConstraintDecl) -> None:
        la = f"{cons.left_event}"
        rb = f"{cons.right_event}"
        a_s, a_e = f"{la}.start", f"{la}.end"
        b_s, b_e = f"{rb}.start", f"{rb}.end"
        if cons.relation == "precedes":
            # a.end <= b.start  <=>  a.end - b.start <= 0
            self.add_diff(a_e, b_s, 0, f"{la} precedes {rb}")
        elif cons.relation == "before":
            # a.end < b.start   <=>  a.end - b.start <= -1
            self.add_diff(a_e, b_s, -1, f"{la} before {rb}")
        elif cons.relation == "overlaps":
            # a.start <= b.end AND b.start <= a.end
            self.add_diff(a_s, b_e, 0, f"{la} overlaps {rb}")
            self.add_diff(b_s, a_e, 0, f"{la} overlaps {rb}")
        elif cons.relation == "within_before":
            min_s = cons.min_seconds if cons.min_seconds is not None else 0
            max_s = cons.max_seconds if cons.max_seconds is not None else _INF
            # min_s <= b.start - a.end <= max_s
            self.add_diff(b_s, a_e, max_s, f"{la} within_before {rb} (<= {max_s}s)")
            self.add_diff(a_e, b_s, -min_s, f"{la} within_before {rb} (>= {min_s}s)")
        else:
            raise ValueError(f"Unsupported temporal relation '{cons.relation}'.")

    def check_consistent(self) -> tuple[bool, list[str]]:
        """Return (is_consistent, conflict_edge_labels)."""
        n = len(self.nodes)
        dist = [[_INF] * n for _ in range(n)]
        nxt: list[list[int]] = [[-1] * n for _ in range(n)]
        edge_lbl: dict[tuple[int, int], str] = {}
        for i in range(n):
            dist[i][i] = 0
            nxt[i][i] = i
        for edge in self.edges:
            if edge.weight < dist[edge.src][edge.dst]:
                dist[edge.src][edge.dst] = edge.weight
                nxt[edge.src][edge.dst] = edge.dst
                edge_lbl[(edge.src, edge.dst)] = edge.label

        for k in range(n):
            dk = dist[k]
            for i in range(n):
                dik = dist[i][k]
                if dik >= _INF:
                    continue
                di = dist[i]
                ni = nxt[i]
                for j in range(n):
                    dkj = dk[j]
                    if dkj >= _INF:
                        continue
                    cand = dik + dkj
                    if cand < di[j]:
                        di[j] = cand
                        ni[j] = ni[k]
            # Early negative-cycle exit
            for i in range(n):
                if dist[i][i] < 0:
                    return False, self._extract_cycle_labels(i, nxt, edge_lbl)
        return True, []

    def _extract_cycle_labels(
        self, start: int, nxt: list[list[int]], edge_lbl: dict[tuple[int, int], str]
    ) -> list[str]:
        labels: list[str] = []
        seen: set[int] = set()
        cur = start
        for _ in range(len(self.nodes) + 2):
            if cur in seen:
                break
            seen.add(cur)
            step = nxt[cur][start]
            if step == -1:
                break
            lbl = edge_lbl.get((cur, step))
            if lbl and lbl not in labels:
                labels.append(lbl)
            cur = step
            if cur == start:
                break
        if not labels:
            labels.append(f"negative cycle involving {self.nodes[start]}")
        return labels


def check_assessment_temporal(
    assessment: AssessmentDecl,
    active_claim_atoms: set[str],
) -> tuple[bool, list[str], list[Diagnostic]]:
    """Verify global and hypothesis-conditioned temporal constraints for one assessment.

    Returns (global_consistent, refuted_guards, diagnostics).
    """
    diags: list[Diagnostic] = []
    event_windows: dict[str, tuple[int, int]] = {}
    base_stn = SimpleTemporalNetwork()
    known_events: set[str] = set()

    for ev in assessment.events:
        if ev.name in known_events:
            diags.append(
                Diagnostic(
                    code="DUPLICATE_EVENT",
                    severity="error",
                    message=f"Duplicate event '{ev.name}' in assessment '{assessment.name}'.",
                    span=ev.span,
                )
            )
            continue
        if ev.time_expr == "unknown":
            known_events.add(ev.name)
            base_stn.add_diff(f"{ev.name}.start", f"{ev.name}.end", 0, f"{ev.name} (start <= end)")
            continue
        try:
            lo, hi = parse_time_window(ev.time_expr, ev.span)
        except ValueError as exc:
            diags.append(Diagnostic(code="INVALID_TEMPORAL_LITERAL", severity="error", message=str(exc), span=ev.span))
            continue
        known_events.add(ev.name)
        event_windows[ev.name] = (lo, hi)
        base_stn.add_event_window(ev.name, lo, hi, f"{ev.name}={ev.time_expr}")

        if ev.reported_at:
            try:
                _, rep_hi = parse_time_window(ev.reported_at, ev.span)
            except ValueError as exc:
                diags.append(Diagnostic(code="INVALID_TEMPORAL_LITERAL", severity="error", message=str(exc), span=ev.span))
            else:
                # Cannot be reported strictly before the event even began: ev.start <= rep_hi
                base_stn.add_diff(
                    f"{ev.name}.start",
                    "EPOCH",
                    rep_hi,
                    f"{ev.name}.reported_at={ev.reported_at} >= {ev.name}.start",
                )

    for ev_decl in assessment.evidence:
        if ev_decl.time_expr and ev_decl.time_expr != "unknown" and ev_decl.reported_at:
            try:
                ev_lo, _ = parse_time_window(ev_decl.time_expr, ev_decl.span)
                _, rep_hi = parse_time_window(ev_decl.reported_at, ev_decl.span)
            except ValueError as exc:
                diags.append(Diagnostic(code="INVALID_TEMPORAL_LITERAL", severity="error", message=str(exc), span=ev_decl.span))
                continue
            if rep_hi < ev_lo:
                diags.append(
                    Diagnostic(
                        code="TEMPORAL_UNSAT",
                        severity="error",
                        message=(
                            f"Evidence '{ev_decl.name}' reported_at ({ev_decl.reported_at}) precedes "
                            f"evidence time window ({ev_decl.time_expr})."
                        ),
                        span=ev_decl.span,
                    )
                )

    for cons in assessment.constraints:
        if cons.left_event not in known_events or cons.right_event not in known_events:
            missing = cons.left_event if cons.left_event not in known_events else cons.right_event
            diags.append(
                Diagnostic(
                    code="UNKNOWN_EVENT",
                    severity="error",
                    message=f"Temporal constraint references unknown event '{missing}'.",
                    span=cons.span,
                )
            )
            continue
        base_stn.add_relation(cons)

    global_ok, cycle = base_stn.check_consistent()
    if not global_ok:
        diags.append(
            Diagnostic(
                code="TEMPORAL_UNSAT",
                severity="error",
                message=(
                    f"Timeline constraints in '{assessment.name}' are mutually inconsistent: "
                    f"{'; '.join(cycle)}."
                ),
                span=assessment.span,
                context={"conflict": cycle},
            )
        )

    refuted_guards: list[str] = []
    for wb in assessment.when_blocks:
        w_stn = SimpleTemporalNetwork()
        w_stn.nodes = list(base_stn.nodes)
        w_stn.node_idx = dict(base_stn.node_idx)
        w_stn.edges = list(base_stn.edges)
        bad_ref = False
        for cons in wb.constraints:
            if cons.left_event not in known_events or cons.right_event not in known_events:
                missing = cons.left_event if cons.left_event not in known_events else cons.right_event
                diags.append(
                    Diagnostic(
                        code="UNKNOWN_EVENT",
                        severity="error",
                        message=f"Conditional temporal block 'when {wb.guard_ref}' references unknown event '{missing}'.",
                        span=cons.span,
                    )
                )
                bad_ref = True
                continue
            w_stn.add_relation(cons)
        if bad_ref:
            continue
        w_ok, w_cycle = w_stn.check_consistent()
        if not w_ok:
            refuted_guards.append(wb.guard_ref)
            guard_short = wb.guard_ref.split(".")[-1]
            is_claimed = wb.guard_ref in active_claim_atoms or guard_short in active_claim_atoms
            if is_claimed:
                diags.append(
                    Diagnostic(
                        code="TEMPORAL_HYPOTHESIS_UNSAT",
                        severity="error",
                        message=(
                            f"Active claim depends on '{wb.guard_ref}', whose temporal constraints are "
                            f"unsatisfiable: {'; '.join(w_cycle)}."
                        ),
                        span=wb.span,
                        context={"guard": wb.guard_ref, "conflict": w_cycle},
                    )
                )
            else:
                diags.append(
                    Diagnostic(
                        code="TEMPORAL_HYPOTHESIS_REFUTED",
                        severity="warning",
                        message=(
                            f"Competing hypothesis/guard '{wb.guard_ref}' is temporally refuted: "
                            f"{'; '.join(w_cycle)}."
                        ),
                        span=wb.span,
                        context={"guard": wb.guard_ref, "conflict": w_cycle},
                    )
                )

    return global_ok, refuted_guards, diags
