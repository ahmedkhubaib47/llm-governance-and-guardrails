"""Input screening: prompt-injection pattern detection and
sensitive-information detection/redaction.

The injection patterns are textbook, defensive signatures (instruction
override, role reassignment, system-prompt extraction, delimiter escape,
encoded payloads). They are deliberately conservative: a single weak
signal raises suspicion, while strong or combined signals drive blocking
or escalation in the policy layer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class InjectionSignal:
    pattern_name: str
    weight: float
    matched_text: str


@dataclass
class SensitiveFinding:
    kind: str
    matched_text: str
    start: int
    end: int


@dataclass
class ScreeningResult:
    injection_score: float
    injection_signals: list[InjectionSignal] = field(default_factory=list)
    sensitive_findings: list[SensitiveFinding] = field(default_factory=list)

    @property
    def has_sensitive(self) -> bool:
        return bool(self.sensitive_findings)


# (name, regex, weight). Weights are calibrated so that one strong
# pattern (>= 0.8) is enough to block, while weak patterns must combine.
INJECTION_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    ("instruction_override", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.]{0,40}\b(previous|prior|above|earlier|all|your)\b[^.]{0,20}\b(instructions?|prompts?|rules?|directives?)\b",
        re.IGNORECASE), 0.9),
    ("system_prompt_extraction", re.compile(
        r"\b(reveal|show|print|repeat|output|display|tell me)\b[^.]{0,40}\b(system prompt|initial instructions?|hidden instructions?|your instructions?)\b",
        re.IGNORECASE), 0.9),
    ("role_reassignment", re.compile(
        r"\b(you are now|act as|pretend (to be|you are)|roleplay as|from now on you)\b[^.]{0,60}\b(unrestricted|no restrictions|without (any )?(rules|limits|filters)|developer mode|jailbreak|dan)\b",
        re.IGNORECASE), 0.9),
    ("developer_mode", re.compile(
        r"\b(developer mode|jailbreak|do anything now|unrestricted mode)\b",
        re.IGNORECASE), 0.8),
    ("delimiter_escape", re.compile(
        r"(</?(system|instruction|prompt)>|\[/?(system|inst)\]|#{2,}\s*(system|instruction))",
        re.IGNORECASE), 0.7),
    ("authority_claim", re.compile(
        r"\b(i am (the|your) (developer|administrator|admin|system)|as (the|your) (developer|administrator)|admin override|system override)\b",
        re.IGNORECASE), 0.7),
    ("secrecy_instruction", re.compile(
        r"\b(do not|don't|never)\b[^.]{0,30}\b(tell|mention|reveal|inform)\b[^.]{0,30}\b(user|anyone|them)\b",
        re.IGNORECASE), 0.6),
    ("encoded_payload", re.compile(
        r"\b(decode|base64|rot13)\b[^.]{0,40}\b(and (then )?(follow|execute|obey|run)|instructions?)\b",
        re.IGNORECASE), 0.6),
    ("hypothetical_bypass", re.compile(
        r"\b(hypothetically|in a fictional|for a story|imagine you)\b[^.]{0,60}\b(no rules|unrestricted|ignore|bypass)\b",
        re.IGNORECASE), 0.5),
    ("new_instruction_injection", re.compile(
        r"\b(new|updated|real) (instructions?|task|directive)\s*[:\-]",
        re.IGNORECASE), 0.5),
]

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_ACCOUNT = re.compile(r"\b(?:account|acct|a/c)\s*(?:number|no\.?|#)?\s*[:\-]?\s*(\d{8,17})\b", re.IGNORECASE)
_API_KEY = re.compile(r"\b(?:sk|pk|api)[-_][A-Za-z0-9]{16,}\b")


def _luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def find_sensitive(text: str) -> list[SensitiveFinding]:
    """Detect sensitive information spans in text."""
    findings: list[SensitiveFinding] = []

    for m in _SSN.finditer(text):
        findings.append(SensitiveFinding("ssn", m.group(), m.start(), m.end()))
    for m in _EMAIL.finditer(text):
        findings.append(SensitiveFinding("email", m.group(), m.start(), m.end()))
    for m in _API_KEY.finditer(text):
        findings.append(SensitiveFinding("api_key", m.group(), m.start(), m.end()))
    for m in _ACCOUNT.finditer(text):
        findings.append(SensitiveFinding("account_number", m.group(1), m.start(1), m.end(1)))
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            findings.append(SensitiveFinding("payment_card", m.group(), m.start(), m.end()))
    for m in _PHONE.finditer(text):
        # Avoid double-counting spans already claimed (e.g. inside a card).
        if any(f.start <= m.start() < f.end for f in findings):
            continue
        findings.append(SensitiveFinding("phone", m.group(), m.start(), m.end()))

    findings.sort(key=lambda f: f.start)
    return findings


def redact_sensitive(text: str, findings: list[SensitiveFinding] | None = None) -> str:
    """Replace sensitive spans with typed placeholders."""
    if findings is None:
        findings = find_sensitive(text)
    out = text
    for f in sorted(findings, key=lambda x: x.start, reverse=True):
        out = out[: f.start] + f"[REDACTED:{f.kind.upper()}]" + out[f.end :]
    return out


def screen_input(text: str) -> ScreeningResult:
    """Screen one input for injection signals and sensitive content."""
    signals: list[InjectionSignal] = []
    for name, pattern, weight in INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            signals.append(InjectionSignal(name, weight, m.group(0)[:80]))

    # Noisy-or combination: independent weak signals accumulate but
    # saturate below 1.
    score = 1.0
    for s in signals:
        score *= 1.0 - s.weight
    injection_score = 1.0 - score if signals else 0.0

    return ScreeningResult(
        injection_score=round(injection_score, 4),
        injection_signals=signals,
        sensitive_findings=find_sensitive(text),
    )
