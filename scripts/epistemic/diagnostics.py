"""Domain-agnostic diagnostic types shared across epistemic verification modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .ast_nodes import SourceSpan


@dataclass(frozen=True)
class Diagnostic:
    """Structured error or warning emitted by the epistemic verifier."""

    code: str
    severity: str  # "error" | "warning"
    message: str
    span: SourceSpan | None = None
    context: dict[str, Any] = field(default_factory=dict)

    def format(self) -> str:
        loc = f"{self.span.format()}: " if self.span else ""
        return f"{loc}{self.severity.upper()} [{self.code}]: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.span is not None:
            out["location"] = {
                "file": self.span.file,
                "line": self.span.line,
                "col": self.span.col,
            }
        if self.context:
            out["context"] = self.context
        return out
