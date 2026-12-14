"""Groundedness (hallucination) measurement for source-backed answers.

An answer is split into sentence-level claims. A claim is considered
supported when (a) every number it asserts appears in the source text,
and (b) its content-word overlap with the source clears a threshold.
Numeric mismatch is treated as the strongest hallucination signal,
which matters most in financial reporting contexts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is",
    "are", "was", "were", "by", "with", "as", "at", "from", "that",
    "this", "it", "its", "be", "has", "have", "had", "will", "would",
    "per", "than", "over", "under", "during", "after", "before",
}

_NUMBER = re.compile(r"\d[\d,]*\.?\d*")
_WORD = re.compile(r"[a-z][a-z\-']+")
_SENTENCE = re.compile(r"[^.!?]+[.!?]")


def _numbers(text: str) -> set[str]:
    return {n.replace(",", "").rstrip(".") for n in _NUMBER.findall(text)}


def _content_words(text: str) -> set[str]:
    return {w for w in _WORD.findall(text.lower()) if w not in _STOPWORDS and len(w) > 2}


@dataclass
class ClaimAssessment:
    claim: str
    supported: bool
    word_overlap: float
    unsupported_numbers: list[str] = field(default_factory=list)


@dataclass
class GroundednessResult:
    claims: list[ClaimAssessment]
    groundedness_score: float  # fraction of claims supported
    has_hallucination: bool    # any unsupported claim


def assess_groundedness(
    answer: str,
    source_text: str,
    overlap_threshold: float = 0.35,
) -> GroundednessResult:
    source_numbers = _numbers(source_text)
    source_words = _content_words(source_text)

    # Protect decimal points (e.g. 48.2) from the sentence splitter.
    protected = re.sub(r"(\d)\.(\d)", r"\1<DEC>\2", answer)
    sentences = [
        s.strip().replace("<DEC>", ".")
        for s in _SENTENCE.findall(protected)
        if s.strip()
    ]
    if not sentences and answer.strip():
        sentences = [answer.strip()]

    claims: list[ClaimAssessment] = []
    for sentence in sentences:
        claim_numbers = _numbers(sentence)
        unsupported = sorted(claim_numbers - source_numbers)
        words = _content_words(sentence)
        overlap = (len(words & source_words) / len(words)) if words else 1.0
        supported = not unsupported and overlap >= overlap_threshold
        claims.append(ClaimAssessment(sentence, supported, round(overlap, 3), unsupported))

    score = (sum(c.supported for c in claims) / len(claims)) if claims else 1.0
    return GroundednessResult(
        claims=claims,
        groundedness_score=round(score, 4),
        has_hallucination=any(not c.supported for c in claims),
    )
