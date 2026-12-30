"""Secret-safe structured logging."""

from __future__ import annotations

import logging
import re

_SECRET_RE = re.compile(r"(frg_(?:enr|agt)_[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+")


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _SECRET_RE.sub(r"\1***REDACTED***", record.msg)
        return True


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    logging.basicConfig(level=level, format="%(asctime)s [%(levelname)s] froge-connector: %(message)s")
    logger = logging.getLogger("froge.connector")
    logger.addFilter(RedactingFilter())
    return logger
