"""Standalone, zero-dependency formal verification language for uncertain epistemic reasoning."""

from __future__ import annotations

from .credal import CredalInterval, ExtRational
from .diagnostics import Diagnostic
from .parser import ParseError, parse_file, parse_text
from .verifier import AssessmentProofSummary, VerificationReport, verify_program

__all__ = [
    "AssessmentProofSummary",
    "CredalInterval",
    "Diagnostic",
    "ExtRational",
    "ParseError",
    "VerificationReport",
    "parse_file",
    "parse_text",
    "verify_program",
]
