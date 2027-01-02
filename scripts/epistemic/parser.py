"""Hand-written pure-stdlib lexer, recursive-descent parser, and module loader for .epi files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Sequence

from .ast_nodes import (
    AndExpr,
    AssessmentDecl,
    AssumptionDecl,
    AtomRef,
    BandDef,
    BandOrIntervalRef,
    BandScaleDecl,
    BoolExpr,
    ClaimDecl,
    ClearanceEntry,
    ClearanceMapDecl,
    EventDecl,
    EvidenceDecl,
    GradeScaleDecl,
    HaltGapDecl,
    HypothesisDecl,
    ImpliesExpr,
    ImportDecl,
    LatticeDecl,
    NotExpr,
    OrExpr,
    PartitionDecl,
    PolicyRuleDecl,
    ProbAssertDecl,
    Program,
    SourceDecl,
    SourceSpan,
    TemporalConstraintDecl,
    UseDecl,
    WhenTemporalBlock,
)

PRELUDES_DIR = Path(__file__).resolve().parent / "preludes"

_DURATION_MULTIPLIERS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ISO_OR_RANGE_RE = re.compile(
    r"\d{4}(?:-(?:Q[1-4]|\d{2}(?:-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?)?))?"
    r"(?:\.\.\d{4}(?:-(?:Q[1-4]|\d{2}(?:-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?)?))?)?"
)
_DURATION_RE = re.compile(r"(\d+)([smhd])(?![A-Za-z0-9_])")
_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?(?:/\d+)?")


class ParseError(ValueError):
    """Syntax error with formatted line/column caret output."""

    def __init__(self, message: str, span: SourceSpan, source_line: str = "") -> None:
        self.message = message
        self.span = span
        self.source_line = source_line
        caret_block = ""
        if source_line:
            pad = " " * max(0, span.col - 1)
            caret_block = f"\n  {source_line}\n  {pad}^"
        super().__init__(f"{span.format()}: Syntax error: {message}{caret_block}")


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    col: int


def tokenize(text: str, filename: str = "<input>") -> list[Token]:
    tokens: list[Token] = []
    lines = text.splitlines()
    i = 0
    n = len(text)
    line = 1
    col = 1

    def _err(msg: str) -> ParseError:
        sline = lines[line - 1] if 1 <= line <= len(lines) else ""
        return ParseError(msg, SourceSpan(filename, line, col), sline)

    while i < n:
        ch = text[i]
        if ch == "\r":
            i += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch in " \t":
            i += 1
            col += 1
            continue
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start_line, start_col = line, col
            i += 2
            col += 2
            closed = False
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    i += 2
                    col += 2
                    closed = True
                    break
                if text[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            if not closed:
                sline = lines[start_line - 1] if 1 <= start_line <= len(lines) else ""
                raise ParseError("Unterminated block comment.", SourceSpan(filename, start_line, start_col), sline)
            continue
        # String literal "..."
        if ch == '"':
            start_line, start_col = line, col
            i += 1
            col += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "n":
                        buf.append("\n")
                    elif nxt == "t":
                        buf.append("\t")
                    else:
                        buf.append(nxt)
                    i += 2
                    col += 2
                    continue
                if c == '"':
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(c)
                i += 1
            if not closed:
                sline = lines[start_line - 1] if 1 <= start_line <= len(lines) else ""
                raise ParseError("Unterminated string literal.", SourceSpan(filename, start_line, start_col), sline)
            tokens.append(Token("STRING", "".join(buf), start_line, start_col))
            continue

        # Multi-char punctuation
        if i + 1 < n:
            two = text[i : i + 2]
            if two in ("->", "=>", ".."):
                tokens.append(Token(two, two, line, col))
                i += 2
                col += 2
                continue

        # Single-char punctuation / operators
        if ch in "{}()[],:.;<!&|=":
            tokens.append(Token(ch, ch, line, col))
            i += 1
            col += 1
            continue

        # Numbers, durations, or ISO date/quarter/range literals
        if ch.isdigit():
            m_iso = _ISO_OR_RANGE_RE.match(text, i)
            if m_iso and (
                len(m_iso.group(0)) == 4
                or "-" in m_iso.group(0)
                or ".." in m_iso.group(0)
            ):
                # Only treat bare 4-digit token as TIME if followed by -, .., or preceded by time:/reported_at:
                val = m_iso.group(0)
                is_clearly_iso = ("-" in val) or (".." in val) or (
                    len(tokens) >= 2
                    and tokens[-1].kind == ":"
                    and tokens[-2].value in ("time", "reported_at")
                )
                if is_clearly_iso:
                    tokens.append(Token("TIME", val, line, col))
                    i += len(val)
                    col += len(val)
                    continue
            m_dur = _DURATION_RE.match(text, i)
            if m_dur:
                val = m_dur.group(0)
                tokens.append(Token("DURATION", val, line, col))
                i += len(val)
                col += len(val)
                continue
            m_num = _NUMBER_RE.match(text, i)
            if m_num:
                val = m_num.group(0)
                tokens.append(Token("NUMBER", val, line, col))
                i += len(val)
                col += len(val)
                continue

        m_id = _IDENT_RE.match(text, i)
        if m_id:
            val = m_id.group(0)
            tokens.append(Token("IDENT", val, line, col))
            i += len(val)
            col += len(val)
            continue

        raise _err(f"Unexpected character '{ch}'.")

    tokens.append(Token("EOF", "", line, col))
    return tokens


def _parse_fraction(raw: str, span: SourceSpan, sline: str) -> Fraction:
    try:
        return Fraction(raw)
    except (ValueError, ZeroDivisionError) as exc:
        raise ParseError(f"Invalid rational literal '{raw}'.", span, sline) from exc


def _parse_duration_seconds(raw: str, span: SourceSpan, sline: str) -> int:
    m = _DURATION_RE.fullmatch(raw)
    if not m:
        raise ParseError(f"Invalid duration '{raw}'.", span, sline)
    return int(m.group(1)) * _DURATION_MULTIPLIERS[m.group(2)]


class _Parser:
    def __init__(self, tokens: list[Token], filename: str, lines: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.filename = filename
        self.lines = lines

    def _cur(self) -> Token:
        return self.tokens[self.pos]

    def _peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def _span(self, tok: Token | None = None) -> SourceSpan:
        t = tok if tok is not None else self._cur()
        return SourceSpan(self.filename, t.line, t.col)

    def _sline(self, tok: Token | None = None) -> str:
        t = tok if tok is not None else self._cur()
        return self.lines[t.line - 1] if 1 <= t.line <= len(self.lines) else ""

    def _err(self, msg: str, tok: Token | None = None) -> ParseError:
        t = tok if tok is not None else self._cur()
        return ParseError(msg, self._span(t), self._sline(t))

    def _advance(self) -> Token:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def _expect(self, kind: str, msg: str | None = None) -> Token:
        tok = self._cur()
        if tok.kind != kind:
            raise self._err(msg or f"Expected '{kind}', got '{tok.value or tok.kind}'.", tok)
        return self._advance()

    def _expect_kw(self, kw: str) -> Token:
        tok = self._cur()
        if tok.kind != "IDENT" or tok.value != kw:
            raise self._err(f"Expected keyword '{kw}', got '{tok.value or tok.kind}'.", tok)
        return self._advance()

    def _accept(self, kind: str) -> Token | None:
        if self._cur().kind == kind:
            return self._advance()
        return None

    def _parse_qualified_pair(self) -> tuple[str, str]:
        first = self._expect("IDENT", "Expected identifier.")
        self._expect(".", "Expected '.' in qualified name.")
        second = self._expect("IDENT", "Expected member identifier after '.'.")
        return (first.value, second.value)

    def _parse_interval(self) -> BandOrIntervalRef:
        start_tok = self._cur()
        if start_tok.kind == "IDENT":
            scale, band = self._parse_qualified_pair()
            return BandOrIntervalRef(scale=scale, band=band, span=self._span(start_tok))
        if start_tok.kind not in ("[", "("):
            raise self._err(f"Expected band name or interval ('[' / '('), got '{start_tok.value or start_tok.kind}'.")
        lb = self._advance()
        lo_tok = self._expect("NUMBER", "Expected lower interval bound number.")
        lo = _parse_fraction(lo_tok.value, self._span(lo_tok), self._sline(lo_tok))
        self._expect(",", "Expected ',' in interval literal.")
        hi_tok = self._expect("NUMBER", "Expected upper interval bound number.")
        hi = _parse_fraction(hi_tok.value, self._span(hi_tok), self._sline(hi_tok))
        rb = self._cur()
        if rb.kind not in ("]", ")"):
            raise self._err("Expected ']' or ')' to close interval literal.", rb)
        self._advance()
        if lo > hi:
            raise self._err(f"Interval lower bound {lo} exceeds upper bound {hi}.", start_tok)
        return BandOrIntervalRef(
            lo=lo,
            hi=hi,
            lo_open=(lb.kind == "("),
            hi_open=(rb.kind == ")"),
            span=self._span(start_tok),
        )

    def _parse_value(self) -> Any:
        tok = self._cur()
        if tok.kind == "STRING":
            self._advance()
            return tok.value
        if tok.kind == "TIME":
            self._advance()
            return tok.value
        if tok.kind == "NUMBER":
            self._advance()
            if "." in tok.value or "/" in tok.value:
                return _parse_fraction(tok.value, self._span(tok), self._sline(tok))
            return int(tok.value)
        if tok.kind == "DURATION":
            self._advance()
            return tok.value
        if tok.kind == "[":
            self._advance()
            items: list[Any] = []
            while self._cur().kind != "]":
                items.append(self._parse_value())
                if not self._accept(","):
                    break
            self._expect("]")
            return items
        if tok.kind == "IDENT":
            if tok.value == "true":
                self._advance()
                return True
            if tok.value == "false":
                self._advance()
                return False
            if self._peek().kind == ".":
                return self._parse_qualified_pair()
            self._advance()
            return tok.value
        raise self._err(f"Unexpected value token '{tok.value or tok.kind}'.", tok)

    def _parse_kv_parens(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        if not self._accept("("):
            return attrs
        while self._cur().kind != ")":
            key_tok = self._expect("IDENT", "Expected attribute name.")
            self._expect(":", f"Expected ':' after attribute '{key_tok.value}'.")
            if key_tok.value == "prob":
                attrs[key_tok.value] = self._parse_interval()
            else:
                attrs[key_tok.value] = self._parse_value()
            if not self._accept(","):
                break
        self._expect(")")
        return attrs

    # Boolean expressions: precedence ! > & > | > ->
    def _parse_bool_expr(self) -> BoolExpr:
        return self._parse_implies()

    def _parse_implies(self) -> BoolExpr:
        left = self._parse_or()
        if self._accept("->"):
            right = self._parse_implies()
            return ImpliesExpr(left=left, right=right, span=left.span)
        return left

    def _parse_or(self) -> BoolExpr:
        left = self._parse_and()
        while self._accept("|"):
            right = self._parse_and()
            left = OrExpr(left=left, right=right, span=left.span)
        return left

    def _parse_and(self) -> BoolExpr:
        left = self._parse_unary()
        while self._accept("&"):
            right = self._parse_unary()
            left = AndExpr(left=left, right=right, span=left.span)
        return left

    def _parse_unary(self) -> BoolExpr:
        if self._cur().kind == "!":
            tok = self._advance()
            return NotExpr(operand=self._parse_unary(), span=self._span(tok))
        if self._accept("("):
            inner = self._parse_bool_expr()
            self._expect(")")
            return inner
        tok = self._expect("IDENT", "Expected atom identifier or '(' in boolean expression.")
        if self._accept("."):
            member = self._expect("IDENT", "Expected member name after '.'.")
            return AtomRef(module=tok.value, name=member.value, span=self._span(tok))
        return AtomRef(module=None, name=tok.value, span=self._span(tok))

    def _parse_optional_separator(self) -> None:
        while self._cur().kind in (";", ","):
            self._advance()

    def parse_program(self) -> Program:
        imports: list[ImportDecl] = []
        uses: list[UseDecl] = []
        lattices: list[LatticeDecl] = []
        band_scales: list[BandScaleDecl] = []
        grade_scales: list[GradeScaleDecl] = []
        clearance_maps: list[ClearanceMapDecl] = []
        policies: list[PolicyRuleDecl] = []
        assessments: list[AssessmentDecl] = []

        while self._cur().kind != "EOF":
            tok = self._cur()
            if tok.kind != "IDENT":
                raise self._err(f"Expected top-level declaration, got '{tok.value or tok.kind}'.", tok)
            kw = tok.value
            if kw == "import":
                self._advance()
                name = self._expect("IDENT", "Expected prelude module name after 'import'.")
                imports.append(ImportDecl(name=name.value, span=self._span(tok)))
            elif kw == "use":
                self._advance()
                name = self._expect("IDENT", "Expected assessment identifier after 'use'.")
                uses.append(UseDecl(assessment_name=name.value, span=self._span(tok)))
            elif kw == "lattice":
                lattices.append(self._parse_lattice())
            elif kw == "band_scale":
                band_scales.append(self._parse_band_scale())
            elif kw == "grade_scale":
                grade_scales.append(self._parse_grade_scale())
            elif kw == "clearance_map":
                clearance_maps.append(self._parse_clearance_map())
            elif kw == "policy":
                policies.append(self._parse_policy())
            elif kw == "assessment":
                assessments.append(self._parse_assessment())
            else:
                raise self._err(f"Unknown top-level declaration '{kw}'.", tok)
            self._parse_optional_separator()

        return Program(
            filename=self.filename,
            imports=tuple(imports),
            uses=tuple(uses),
            lattices=tuple(lattices),
            band_scales=tuple(band_scales),
            grade_scales=tuple(grade_scales),
            clearance_maps=tuple(clearance_maps),
            policies=tuple(policies),
            assessments=tuple(assessments),
        )

    def _parse_lattice(self) -> LatticeDecl:
        kw = self._expect_kw("lattice")
        name = self._expect("IDENT", "Expected lattice name.")
        self._expect("{")
        edges: list[tuple[str, str]] = []
        nodes: list[str] = []
        while self._cur().kind != "}":
            chain = [self._expect("IDENT", "Expected lattice level name.").value]
            while self._accept("<"):
                chain.append(self._expect("IDENT", "Expected lattice level name after '<'.").value)
            for node in chain:
                if node not in nodes:
                    nodes.append(node)
            for idx in range(len(chain) - 1):
                edges.append((chain[idx], chain[idx + 1]))
            self._parse_optional_separator()
        self._expect("}")
        return LatticeDecl(name=name.value, edges=tuple(edges), nodes=tuple(nodes), span=self._span(kw))

    def _parse_band_scale(self) -> BandScaleDecl:
        kw = self._expect_kw("band_scale")
        name = self._expect("IDENT", "Expected band scale name.")
        self._expect("{")
        bands: list[BandDef] = []
        while self._cur().kind != "}":
            btok = self._expect("IDENT", "Expected band name.")
            self._accept("=")
            self._accept(":")
            iv = self._parse_interval()
            if not iv.is_literal or iv.lo is None or iv.hi is None:
                raise self._err(f"Band '{btok.value}' must use an interval literal like [0.40, 0.50).", btok)
            bands.append(
                BandDef(
                    name=btok.value,
                    lo=iv.lo,
                    hi=iv.hi,
                    lo_open=iv.lo_open,
                    hi_open=iv.hi_open,
                    span=self._span(btok),
                )
            )
            self._parse_optional_separator()
        self._expect("}")
        return BandScaleDecl(name=name.value, bands=tuple(bands), span=self._span(kw))

    def _parse_grade_scale(self) -> GradeScaleDecl:
        kw = self._expect_kw("grade_scale")
        name = self._expect("IDENT", "Expected grade scale name.")
        self._expect("{")
        grades: list[str] = []
        while self._cur().kind != "}":
            gtok = self._expect("IDENT", "Expected grade code.")
            grades.append(gtok.value)
            self._parse_optional_separator()
        self._expect("}")
        return GradeScaleDecl(name=name.value, grades=tuple(grades), span=self._span(kw))

    def _parse_clearance_map(self) -> ClearanceMapDecl:
        kw = self._expect_kw("clearance_map")
        name = self._expect("IDENT", "Expected clearance map name.")
        self._expect_kw("on")
        lat_name = self._expect("IDENT", "Expected lattice name after 'on'.")
        self._expect("{")
        entries: list[ClearanceEntry] = []
        while self._cur().kind != "}":
            etok = self._expect("IDENT", "Expected clearance entry name.")
            self._expect("->", "Expected '->' after clearance entry name.")
            lvl = self._expect("IDENT", "Expected lattice level after '->'.")
            attrs = self._parse_kv_parens()
            entries.append(
                ClearanceEntry(
                    name=etok.value,
                    lattice_name=lat_name.value,
                    max_level=lvl.value,
                    external_only=bool(attrs.get("external_only", False)),
                    span=self._span(etok),
                )
            )
            self._parse_optional_separator()
        self._expect("}")
        return ClearanceMapDecl(
            name=name.value,
            lattice_name=lat_name.value,
            entries=tuple(entries),
            span=self._span(kw),
        )

    def _parse_policy(self) -> PolicyRuleDecl:
        kw = self._expect_kw("policy")
        name = self._expect("IDENT", "Expected policy rule name.")
        self._expect(":", "Expected ':' after policy rule name.")
        kind = self._expect("IDENT", "Expected policy rule kind.")
        attrs = self._parse_kv_parens()
        return PolicyRuleDecl(
            name=name.value,
            kind=kind.value,
            params=tuple(attrs.items()),
            span=self._span(kw),
        )

    def _parse_temporal_constraint(self) -> TemporalConstraintDecl:
        kw = self._expect_kw("constraint")
        left = self._expect("IDENT", "Expected event name.")
        rel_tok = self._expect("IDENT", "Expected temporal relation (precedes|before|overlaps|within).")
        if rel_tok.value == "within":
            self._expect("[")
            lo_tok = self._expect("DURATION", "Expected min duration (e.g. 0d).")
            min_s = _parse_duration_seconds(lo_tok.value, self._span(lo_tok), self._sline(lo_tok))
            self._expect("..")
            hi_tok = self._expect("DURATION", "Expected max duration (e.g. 30d).")
            max_s = _parse_duration_seconds(hi_tok.value, self._span(hi_tok), self._sline(hi_tok))
            self._expect("]")
            self._expect_kw("before")
            right = self._expect("IDENT", "Expected right event name after 'before'.")
            return TemporalConstraintDecl(
                left_event=left.value,
                relation="within_before",
                right_event=right.value,
                min_seconds=min_s,
                max_seconds=max_s,
                span=self._span(kw),
            )
        if rel_tok.value not in ("precedes", "before", "overlaps"):
            raise self._err(f"Unknown temporal relation '{rel_tok.value}'.", rel_tok)
        right = self._expect("IDENT", "Expected right event name.")
        return TemporalConstraintDecl(
            left_event=left.value,
            relation=rel_tok.value,
            right_event=right.value,
            min_seconds=None,
            max_seconds=None,
            span=self._span(kw),
        )

    def _parse_assessment(self) -> AssessmentDecl:
        kw = self._expect_kw("assessment")
        name = self._expect("IDENT", "Expected assessment identifier.")
        header_attrs = self._parse_kv_parens()
        external_id = str(header_attrs["id"]) if "id" in header_attrs else None
        raw_clr = header_attrs.get("clearance")
        clearance: tuple[str, str] | None = None
        if isinstance(raw_clr, tuple) and len(raw_clr) == 2:
            clearance = (str(raw_clr[0]), str(raw_clr[1]))
        elif raw_clr is not None:
            raise self._err("Assessment clearance must be a qualified name like Clearance.team_internal.")
        flags = {k: v for k, v in header_attrs.items() if k not in ("id", "clearance")}

        self._expect("{")
        sources: list[SourceDecl] = []
        evidence: list[EvidenceDecl] = []
        events: list[EventDecl] = []
        constraints: list[TemporalConstraintDecl] = []
        when_blocks: list[WhenTemporalBlock] = []
        partitions: list[PartitionDecl] = []
        hypotheses: list[HypothesisDecl] = []
        assumptions: list[AssumptionDecl] = []
        prob_asserts: list[ProbAssertDecl] = []
        claims: list[ClaimDecl] = []
        halt_gaps: list[HaltGapDecl] = []

        while self._cur().kind != "}":
            tok = self._cur()
            if tok.kind != "IDENT":
                raise self._err(f"Expected assessment statement, got '{tok.value or tok.kind}'.", tok)
            stmt = tok.value
            if stmt == "source":
                self._advance()
                sname = self._expect("IDENT", "Expected source name.")
                attrs = self._parse_kv_parens()
                sources.append(
                    SourceDecl(
                        name=sname.value,
                        group=str(attrs["group"]) if "group" in attrs else None,
                        first_party=bool(attrs.get("first_party", False)),
                        baseline_only=bool(attrs.get("baseline_only", False)),
                        span=self._span(tok),
                    )
                )
            elif stmt == "evidence":
                self._advance()
                ename = self._expect("IDENT", "Expected evidence name.")
                self._expect_kw("from")
                sname = self._expect("IDENT", "Expected source name after 'from'.")
                attrs = self._parse_kv_parens()
                raw_grade = attrs.get("grade")
                grade = (str(raw_grade[0]), str(raw_grade[1])) if isinstance(raw_grade, tuple) else None
                raw_tlp = attrs.get("tlp")
                tlp = (str(raw_tlp[0]), str(raw_tlp[1])) if isinstance(raw_tlp, tuple) else None
                raw_derived = attrs.get("derived_from", [])
                derived_items: list[str] = []
                if isinstance(raw_derived, list):
                    for d in raw_derived:
                        if isinstance(d, tuple) and len(d) == 2:
                            derived_items.append(f"{d[0]}.{d[1]}")
                        else:
                            derived_items.append(str(d))
                evidence.append(
                    EvidenceDecl(
                        name=ename.value,
                        source_name=sname.value,
                        grade=grade,
                        tlp=tlp,
                        time_expr=str(attrs["time"]) if "time" in attrs else None,
                        reported_at=str(attrs["reported_at"]) if "reported_at" in attrs else None,
                        derived_from=tuple(derived_items),
                        verified=bool(attrs.get("verified", False)),
                        diagnostic=bool(attrs.get("diagnostic", True)),
                        external_uri=bool(attrs.get("external_uri", True)),
                        span=self._span(tok),
                    )
                )
            elif stmt == "event":
                self._advance()
                evname = self._expect("IDENT", "Expected event name.")
                attrs = self._parse_kv_parens()
                time_expr = str(attrs.get("time", "unknown"))
                raw_refs = attrs.get("evidence", [])
                ev_refs = tuple(str(r) for r in raw_refs) if isinstance(raw_refs, list) else ()
                events.append(
                    EventDecl(
                        name=evname.value,
                        time_expr=time_expr,
                        reported_at=str(attrs["reported_at"]) if "reported_at" in attrs else None,
                        evidence_refs=ev_refs,
                        span=self._span(tok),
                    )
                )
            elif stmt == "constraint":
                constraints.append(self._parse_temporal_constraint())
            elif stmt == "when":
                self._advance()
                g_tok = self._expect("IDENT", "Expected hypothesis/guard identifier after 'when'.")
                guard_ref = g_tok.value
                if self._accept("."):
                    guard_ref = f"{guard_ref}.{self._expect('IDENT', 'Expected member after dot.').value}"
                self._expect("{")
                w_cons: list[TemporalConstraintDecl] = []
                while self._cur().kind != "}":
                    w_cons.append(self._parse_temporal_constraint())
                    self._parse_optional_separator()
                self._expect("}")
                when_blocks.append(
                    WhenTemporalBlock(guard_ref=guard_ref, constraints=tuple(w_cons), span=self._span(tok))
                )
            elif stmt == "partition":
                self._advance()
                pname = self._expect("IDENT", "Expected partition name.")
                self._expect("{")
                members: list[str] = []
                while self._cur().kind != "}":
                    members.append(self._expect("IDENT", "Expected partition member name.").value)
                    self._parse_optional_separator()
                self._expect("}")
                partitions.append(PartitionDecl(name=pname.value, members=tuple(members), span=self._span(tok)))
            elif stmt == "hypothesis":
                self._advance()
                hname = self._expect("IDENT", "Expected hypothesis name.")
                attrs = self._parse_kv_parens()
                prob_val = attrs.get("prob")
                prob_ref = prob_val if isinstance(prob_val, BandOrIntervalRef) else None
                hypotheses.append(HypothesisDecl(name=hname.value, prob_ref=prob_ref, span=self._span(tok)))
            elif stmt == "assumption":
                self._advance()
                aname = self._expect("IDENT", "Expected assumption name.")
                attrs = self._parse_kv_parens()
                desc: str | None = None
                if self._cur().kind == "STRING":
                    desc = self._advance().value
                prob_val = attrs.get("prob")
                prob_ref = prob_val if isinstance(prob_val, BandOrIntervalRef) else None
                raw_frag = attrs.get("fragility")
                frag = (str(raw_frag[0]), str(raw_frag[1])) if isinstance(raw_frag, tuple) else None
                status = str(attrs.get("status", "unverified"))
                assumptions.append(
                    AssumptionDecl(
                        name=aname.value,
                        prob_ref=prob_ref,
                        fragility=frag,
                        status=status,
                        description=desc,
                        span=self._span(tok),
                    )
                )
            elif stmt == "assert":
                self._advance()
                self._expect_kw("prob")
                self._expect("(")
                expr = self._parse_bool_expr()
                self._expect(")")
                self._expect_kw("in")
                target = self._parse_interval()
                prob_asserts.append(ProbAssertDecl(expr=expr, target=target, span=self._span(tok)))
            elif stmt == "claim":
                self._advance()
                cname = self._expect("IDENT", "Expected claim name.")
                given_expr: BoolExpr | None = None
                if self._cur().kind == "IDENT" and self._cur().value == "given":
                    self._advance()
                    given_expr = self._parse_bool_expr()
                self._expect("=>", "Expected '=>' before claim judgment '(prob: ..., confidence: ...)'.")
                attrs = self._parse_kv_parens()
                desc = None
                if self._cur().kind == "STRING":
                    desc = self._advance().value
                prob_val = attrs.get("prob")
                if not isinstance(prob_val, BandOrIntervalRef):
                    raise self._err(f"Claim '{cname.value}' must specify 'prob: <Band|[lo, hi]>'.", tok)
                conf_val = attrs.get("confidence")
                if not (isinstance(conf_val, tuple) and len(conf_val) == 2):
                    raise self._err(f"Claim '{cname.value}' must specify 'confidence: <Lattice.Level>'.", tok)
                raw_tested = attrs.get("tested", [])
                tested_ids = tuple(str(t) for t in raw_tested) if isinstance(raw_tested, list) else ()
                claim_flags = tuple((k, v) for k, v in attrs.items() if k not in ("prob", "confidence", "tested"))
                claims.append(
                    ClaimDecl(
                        name=cname.value,
                        given=given_expr,
                        prob=prob_val,
                        confidence=(str(conf_val[0]), str(conf_val[1])),
                        tested_ids=tested_ids,
                        flags=claim_flags,
                        description=desc,
                        span=self._span(tok),
                    )
                )
            elif stmt == "halt_gap":
                self._advance()
                gname = self._expect("IDENT", "Expected gap name.")
                attrs = self._parse_kv_parens()
                desc = None
                if self._cur().kind == "STRING":
                    desc = self._advance().value
                raw_res = attrs.get("resolves", [])
                resolves = tuple(str(r) for r in raw_res) if isinstance(raw_res, list) else ()
                halt_gaps.append(HaltGapDecl(name=gname.value, resolves=resolves, description=desc, span=self._span(tok)))
            else:
                raise self._err(f"Unknown statement '{stmt}' inside assessment '{name.value}'.", tok)
            self._parse_optional_separator()

        self._expect("}")
        return AssessmentDecl(
            name=name.value,
            external_id=external_id,
            clearance=clearance,
            flags=tuple(flags.items()),
            sources=tuple(sources),
            evidence=tuple(evidence),
            events=tuple(events),
            constraints=tuple(constraints),
            when_blocks=tuple(when_blocks),
            partitions=tuple(partitions),
            hypotheses=tuple(hypotheses),
            assumptions=tuple(assumptions),
            prob_asserts=tuple(prob_asserts),
            claims=tuple(claims),
            halt_gaps=tuple(halt_gaps),
            span=self._span(kw),
        )


def parse_text(text: str, filename: str = "<input>") -> Program:
    """Parse an .epi source string into a Program AST."""
    lines = text.splitlines()
    tokens = tokenize(text, filename=filename)
    return _Parser(tokens, filename=filename, lines=lines).parse_program()


def parse_file(path: Path) -> Program:
    """Read and parse an .epi file from disk."""
    return parse_text(path.read_text(encoding="utf-8"), filename=str(path))


class ModuleLoader:
    """Resolves `import <prelude>` and `use <assessment>` modules with cycle protection."""

    def __init__(
        self,
        search_paths: Sequence[Path] = (),
        virtual_resolver: Callable[[str], Program | None] | None = None,
    ) -> None:
        self.search_paths = [Path(p) for p in search_paths] + [PRELUDES_DIR]
        self.virtual_resolver = virtual_resolver
        self.loaded_preludes: dict[str, Program] = {}
        self.loaded_assessments: dict[str, Program] = {}

    def resolve_prelude(self, name: str, span: SourceSpan) -> Program:
        if name in self.loaded_preludes:
            return self.loaded_preludes[name]
        for base in self.search_paths:
            candidate = base / f"{name}.epi"
            if candidate.is_file():
                prog = parse_file(candidate)
                self.loaded_preludes[name] = prog
                return prog
        raise FileNotFoundError(f"{span.format()}: Prelude module '{name}' not found in search paths.")

    def resolve_assessment(self, name: str, span: SourceSpan, visiting: set[str]) -> Program:
        if name in visiting:
            raise ValueError(f"{span.format()}: Circular 'use' dependency involving assessment '{name}'.")
        if name in self.loaded_assessments:
            return self.loaded_assessments[name]
        if self.virtual_resolver is not None:
            vprog = self.virtual_resolver(name)
            if vprog is not None:
                self.loaded_assessments[name] = vprog
                return vprog
        for base in self.search_paths:
            for candidate in (base / f"{name}.epi", base / f"{name.replace('_', '-')}.epi"):
                if candidate.is_file():
                    prog = parse_file(candidate)
                    self.loaded_assessments[name] = prog
                    return prog
        raise FileNotFoundError(f"{span.format()}: Upstream assessment '{name}' not found for 'use {name}'.")
