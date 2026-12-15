from __future__ import annotations

from typing import Any, List, Optional

from ..models import Finding, Primitive, Severity, Threat
from ..rules import EXTRA_RULES, NIST_IR_8547


def make_finding(rule_id: str, file: str, *, algorithm: str, primitive: Primitive,
                 threat: Threat, message: str, line: int = 0, snippet: str = "",
                 severity: Optional[Severity] = None, replacement: str = "",
                 references: Optional[List[str]] = None, confidence: str = "high",
                 **details: Any) -> Finding:
    title, default_sev, remediation = EXTRA_RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity or default_sev,
        threat=threat,
        primitive=primitive,
        algorithm=algorithm,
        file=file,
        line=line,
        snippet=snippet,
        message=message,
        remediation=remediation,
        replacement=replacement,
        references=references if references is not None else [NIST_IR_8547],
        details={k: v for k, v in details.items() if v not in (None, "")},
        confidence=confidence,
    )
