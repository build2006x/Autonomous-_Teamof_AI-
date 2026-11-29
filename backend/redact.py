"""
PII & Secret Redaction Module for WAR ROOM.

Removes tokens, API keys, emails, and IP addresses from stack traces, logs,
and nested payloads using a two-stage pipeline:
  1. Regex pass for high-confidence secret/token formats, emails, and IPv4/IPv6.
  2. Microsoft Presidio (AnalyzerEngine + AnonymizerEngine) pass for structured
     PII & custom secret entity recognition.

Run `redact_payload(payload)` on every payload before any LLM or external
analysis call.
"""

from functools import lru_cache
import re
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Stage 1: Regex patterns for tokens, secrets, emails, and IP addresses
# ---------------------------------------------------------------------------

REGEX_RULES: List[Tuple[re.Pattern, str]] = [
    # GitHub tokens (classic & fine-grained)
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_TOKEN>"),
    # Sentry Auth Tokens
    (re.compile(r"\b(?:sntrys|sntryu)_[A-Za-z0-9_=+\-]{16,}\b"), "<REDACTED_TOKEN>"),
    # OpenAI / Anthropic / Stripe style secret keys
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"), "<REDACTED_TOKEN>"),
    # Google / Gemini API keys
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "<REDACTED_TOKEN>"),
    # AWS Access Key IDs
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<REDACTED_TOKEN>"),
    # Slack tokens
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "<REDACTED_TOKEN>"),
    # JWTs (three base64url segments starting with eyJ)
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b"),
        "<REDACTED_TOKEN>",
    ),
    # Authorization headers: Bearer <token>, Token <token>, Basic <token>
    (
        re.compile(r"(?i)\b(Bearer|Token|Basic)\s+[A-Za-z0-9_\-\.=+/]{8,}"),
        r"\1 <REDACTED_TOKEN>",
    ),
    # Key=value or JSON-style secrets (api_key, auth_token, access_token, secret, password)
    (
        re.compile(
            r"(?i)(\b(?:api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|secret[_-]?key|client[_-]?secret|sentry[_-]?auth[_-]?token|password|passwd|token)\b\s*[:=]\s*[\"']?)([^\"'\s,;}\]]{6,})([\"']?)"
        ),
        r"\1<REDACTED_TOKEN>\3",
    ),
    # Email addresses
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "<REDACTED_EMAIL>",
    ),
    # IPv4 addresses (valid 0-255 octets)
    (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
        "<REDACTED_IP>",
    ),
    # IPv6 addresses (full or compressed, e.g. 2001:0db8:85a3::8a2e:0370:7334)
    (
        re.compile(
            r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])"
        ),
        "<REDACTED_IP>",
    ),
]


# ---------------------------------------------------------------------------
# Stage 2: Microsoft Presidio Analyzer + Anonymizer
# ---------------------------------------------------------------------------

PRESIDIO_ENTITIES = [
    "EMAIL_ADDRESS",
    "IP_ADDRESS",
    "API_TOKEN",
    "PHONE_NUMBER",
    "CREDIT_CARD",
]


@lru_cache(maxsize=1)
def _get_presidio_engines():
    """Initialize Presidio AnalyzerEngine and AnonymizerEngine lazily."""
    try:
        import spacy
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import SpacyNlpEngine
        from presidio_analyzer.predefined_recognizers import (
            CreditCardRecognizer,
            EmailRecognizer,
            IpRecognizer,
            PhoneRecognizer,
        )
        from presidio_anonymizer import AnonymizerEngine

        class _BlankSpacyNlpEngine(SpacyNlpEngine):
            def load(self) -> None:
                self.nlp = {"en": spacy.blank("en")}

        nlp_engine = _BlankSpacyNlpEngine()
        nlp_engine.load()

        registry = RecognizerRegistry()
        registry.add_recognizer(EmailRecognizer())
        registry.add_recognizer(IpRecognizer())
        registry.add_recognizer(PhoneRecognizer())
        registry.add_recognizer(CreditCardRecognizer())
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="API_TOKEN",
                patterns=[
                    Pattern(
                        name="generic_high_entropy_token",
                        regex=r"\b(?:ghp|gho|sntrys|sk|xoxb|AKIA)[A-Za-z0-9_\-]{12,}\b",
                        score=0.9,
                    )
                ],
            )
        )

        analyzer = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=["en"],
        )
        anonymizer = AnonymizerEngine()
        return analyzer, anonymizer
    except Exception:
        return None, None


def is_presidio_active() -> bool:
    """Return True if Presidio AnalyzerEngine & AnonymizerEngine are loaded."""
    analyzer, anonymizer = _get_presidio_engines()
    return analyzer is not None and anonymizer is not None


def _apply_presidio(text: str) -> str:
    analyzer, anonymizer = _get_presidio_engines()
    if analyzer is None or anonymizer is None or not text:
        return text

    from presidio_anonymizer.entities import OperatorConfig

    results = analyzer.analyze(
        text=text,
        entities=PRESIDIO_ENTITIES,
        language="en",
    )
    if not results:
        return text

    operators = {
        "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<REDACTED_EMAIL>"}),
        "IP_ADDRESS": OperatorConfig("replace", {"new_value": "<REDACTED_IP>"}),
        "API_TOKEN": OperatorConfig("replace", {"new_value": "<REDACTED_TOKEN>"}),
        "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "<REDACTED_PHONE>"}),
        "CREDIT_CARD": OperatorConfig("replace", {"new_value": "<REDACTED_CARD>"}),
        "DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"}),
    }
    anonymized = anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        operators=operators,
    )
    return anonymized.text


def _apply_regex(text: str) -> str:
    redacted = text
    for pattern, replacement in REGEX_RULES:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def redact_text(text: str) -> str:
    """Redact tokens, emails, and IP addresses from a string using Presidio + regex."""
    if not text:
        return text
    # Run Presidio first on original text, then run regex pass to catch any remaining tokens/IPs/emails
    stage1 = _apply_presidio(text)
    stage2 = _apply_regex(stage1)
    return stage2


def redact_payload(payload: Any) -> Any:
    """Recursively redact all strings inside dicts, lists, tuples, or raw strings."""
    if isinstance(payload, str):
        return redact_text(payload)
    if isinstance(payload, dict):
        return {k: redact_payload(v) for k, v in payload.items()}
    if isinstance(payload, list):
        return [redact_payload(item) for item in payload]
    if isinstance(payload, tuple):
        return tuple(redact_payload(item) for item in payload)
    return payload
