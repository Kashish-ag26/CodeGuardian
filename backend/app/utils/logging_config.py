"""Logging configuration with a secret-scrubbing filter."""
from __future__ import annotations

import logging

from app.utils.redaction import redact_text


class SecretScrubFilter(logging.Filter):
    """Redacts anything that looks like a credential from log records."""

    def __init__(self, extra_secrets: list[str] | None = None):
        super().__init__()
        self.extra_secrets = [s for s in (extra_secrets or []) if s]

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover
            return True
        record.msg = redact_text(msg, self.extra_secrets)
        record.args = ()
        return True


def configure_logging(extra_secrets: list[str] | None = None) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    handler.addFilter(SecretScrubFilter(extra_secrets))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for noisy in ("httpx", "httpcore", "google_genai", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
