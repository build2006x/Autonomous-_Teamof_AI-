"""Tests for redact.py verifying fake tokens, emails, and IP addresses never appear in output."""

import base64
import json
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from pipeline import incident_analyzer
from pipeline.redact import is_presidio_active, redact_payload, redact_text


def _b64u(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


# Built dynamically at runtime so secret scanners (e.g. GitGuardian) do not flag test fixtures
FAKE_GITHUB_TOKEN = "ghp_" + "1234567890abcdef" * 2 + "abcd"
FAKE_SENTRY_TOKEN = "sntrys_" + "FAKE_SENTRY_TOKEN_" + "9876543210abcdef"
FAKE_OPENAI_KEY = "sk-" + "proj-" + "FakeOpenAIKey9876543210abcdef"
FAKE_JWT = ".".join(
    [
        _b64u({"alg": "HS256", "typ": "JWT"}),
        _b64u({"sub": "1234567890", "email": "john@example.com"}),
        "FakeSignaturePartForUnitTestOnly1234567890",
    ]
)
FAKE_BEARER = "Bearer " + "SuperSecretBearerToken_9988776655"
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_EMAIL_1 = "alice.developer@company-internal.io"
FAKE_EMAIL_2 = "oncall+alerts@prod.example.com"
FAKE_IPV4_1 = "192.168.42.105"
FAKE_IPV4_2 = "10.24.0.88"
FAKE_IPV6 = "2001:0db8:85a3::8a2e:0370:7334"


def test_presidio_engine_is_active():
    assert is_presidio_active() is True


def test_redact_text_removes_tokens_emails_and_ips():
    raw_log = (
        f"2026-11-29 ERROR Auth failed for {FAKE_EMAIL_1} from {FAKE_IPV4_1} "
        f"(proxy {FAKE_IPV4_2}, ipv6 {FAKE_IPV6})\n"
        f"Authorization: {FAKE_BEARER}\n"
        f"github_token={FAKE_GITHUB_TOKEN}\n"
        f"SENTRY_AUTH_TOKEN={FAKE_SENTRY_TOKEN}\n"
        f"OPENAI_API_KEY={FAKE_OPENAI_KEY}\n"
        f"aws_key={FAKE_AWS_KEY}\n"
        f"jwt={FAKE_JWT}\n"
        f"Notify {FAKE_EMAIL_2} immediately."
    )

    cleaned = redact_text(raw_log)

    for secret in [
        FAKE_GITHUB_TOKEN,
        FAKE_SENTRY_TOKEN,
        FAKE_OPENAI_KEY,
        FAKE_JWT,
        "SuperSecretBearerToken_9988776655",
        FAKE_AWS_KEY,
        FAKE_EMAIL_1,
        FAKE_EMAIL_2,
        FAKE_IPV4_1,
        FAKE_IPV4_2,
        FAKE_IPV6,
    ]:
        assert secret not in cleaned, f"Leaked secret in output: {secret}"

    assert "<REDACTED_TOKEN>" in cleaned
    assert "<REDACTED_EMAIL>" in cleaned
    assert "<REDACTED_IP>" in cleaned


def test_redact_payload_sanitizes_nested_stack_trace_and_logs():
    payload = {
        "error_title": f"RuntimeError: failed for {FAKE_EMAIL_1}",
        "stack_trace": (
            f"Traceback (most recent call last):\n"
            f'  File "app/auth.py", line 42, in verify\n'
            f"    raise ValueError('Invalid token {FAKE_GITHUB_TOKEN} from {FAKE_IPV4_1}')\n"
        ),
        "breadcrumbs": [
            {"message": f"POST /login user={FAKE_EMAIL_2} ip={FAKE_IPV4_2}"},
            {"message": f"Header Authorization: {FAKE_BEARER}"},
        ],
    }

    cleaned = redact_payload(payload)
    serialized = json.dumps(cleaned)

    for secret in [
        FAKE_EMAIL_1,
        FAKE_EMAIL_2,
        FAKE_GITHUB_TOKEN,
        FAKE_IPV4_1,
        FAKE_IPV4_2,
        "SuperSecretBearerToken_9988776655",
    ]:
        assert secret not in serialized, f"Leaked secret in payload: {secret}"


def test_incident_analyzer_redacts_before_analysis():
    result = incident_analyzer.analyze_incident(
        app_url="https://api.example.com/health",
        health_check={
            "status_code": 500,
            "latency_ms": 250,
            "error_message": f"Upstream error from {FAKE_IPV4_1} for {FAKE_EMAIL_1}",
        },
        sentry_data={
            "fetched": True,
            "error_title": f"AuthError: rejected {FAKE_SENTRY_TOKEN}",
            "stack_trace": f"AuthError: {FAKE_OPENAI_KEY} at 10.24.0.88",
            "issues": [
                {
                    "title": f"AuthError for {FAKE_EMAIL_2}",
                    "culprit": "app/auth.py",
                    "exceptions": [
                        {
                            "type": "AuthError",
                            "value": f"bad token {FAKE_GITHUB_TOKEN} from {FAKE_IPV4_2}",
                            "frames": [{"filename": "app/auth.py", "function": "login", "lineNo": 19}],
                        }
                    ],
                    "breadcrumbs": [{"level": "error", "category": "http", "message": f"jwt={FAKE_JWT}"}],
                }
            ],
        },
        repo_files=[
            {
                "path": "app/auth.py",
                "content": f'API_KEY = "{FAKE_OPENAI_KEY}"\nADMIN = "{FAKE_EMAIL_1}"\n',
            }
        ],
    )

    serialized = json.dumps(result)
    for secret in [
        FAKE_GITHUB_TOKEN,
        FAKE_SENTRY_TOKEN,
        FAKE_OPENAI_KEY,
        FAKE_JWT,
        FAKE_EMAIL_1,
        FAKE_EMAIL_2,
        FAKE_IPV4_1,
        FAKE_IPV4_2,
    ]:
        assert secret not in serialized, f"Secret leaked into incident report: {secret}"
