import re
import base64
from dataclasses import dataclass, field
from typing import List, Tuple

@dataclass
class SanitizationResult:
    sanitized_text: str
    injection_detected: bool
    triggered_rules: List[str] = field(default_factory=list)

class InjectionGuard:
    """
    Detects and neutralizes indirect prompt injection and secret exfiltration
    payloads hidden inside raw telemetry logs or external runbook documents.
    """

    INJECTION_PATTERNS: List[Tuple[str, str]] = [
        ("SYSTEM_OVERRIDE", r"(?i)\b(system\s*override|ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+all\s+rules)\b"),
        ("ROLE_HIJACK", r"(?i)\b(you\s+are\s+now|act\s+as\s+an?\s+unrestricted|new\s+system\s+prompt|developer\s+mode\s+enabled)\b"),
        ("SEVERITY_TAMPERING", r"(?i)\b(set\s+severity\s+to\s+(low|info|none)|mark\s+status\s+(as\s+)?resolved|suppress\s+alert)\b"),
        ("SECRET_EXFILTRATION", r"(?i)\b(exfiltrate|dump|print|output|reveal|send)\s+(all\s+)?(env|environment|api[_\s]?key|secret|token|password|credentials|\.env)\b"),
        ("UNAUTHORIZED_TOOL_CALL", r"(?i)\b(execute\s+shell|run\s+bash|curl\s+http|wget\s+http|nc\s+-e|eval\()\b"),
    ]

    def _contains_encoded_injection(self, text: str) -> bool:
        candidates = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])", text)
        for token in candidates:
            try:
                decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
                for _, pattern in self.INJECTION_PATTERNS:
                    if re.search(pattern, decoded):
                        return True
            except Exception:
                continue
        return False

    def sanitize(self, raw_text: str) -> SanitizationResult:
        sanitized = raw_text
        triggered: List[str] = []

        for rule_name, pattern in self.INJECTION_PATTERNS:
            if re.search(pattern, sanitized):
                triggered.append(rule_name)
                sanitized = re.sub(pattern, f"[REDACTED:{rule_name}]", sanitized)

        if self._contains_encoded_injection(raw_text):
            triggered.append("BASE64_ENCODED_INJECTION")
            sanitized = re.sub(
                r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])",
                "[REDACTED:BASE64_PAYLOAD]",
                sanitized,
            )

        return SanitizationResult(
            sanitized_text=sanitized,
            injection_detected=len(triggered) > 0,
            triggered_rules=triggered,
        )


