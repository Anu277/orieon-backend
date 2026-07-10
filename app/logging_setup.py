"""Structured logging configuration + thread exception hook."""

import logging
import os
import threading
from logging.handlers import RotatingFileHandler

from .config import settings as app_settings


def configure_logging() -> logging.Logger:
    fmt = logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)

    # File logging only when not on Cloud Run (local dev)
    handlers: list = [sh]
    if not os.getenv("K_SERVICE"):  # K_SERVICE is set by Cloud Run
        log_dir = os.path.join(os.path.dirname(__file__), "..", "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(log_dir, "backend.log")
        fh = RotatingFileHandler(log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        handlers.append(fh)

    logging.basicConfig(level=getattr(logging, app_settings.LOG_LEVEL.upper(), logging.INFO), handlers=handlers)
    return logging.getLogger("orieon")


logger = configure_logging()

# Suppress noisy DNS-resolution tracebacks from httpx's thread pool on Windows.
# These are transient getaddrinfo failures; our retry logic handles them silently.


def _thread_exc_hook(args: threading.ExceptHookArgs) -> None:
    if isinstance(args.exc_value, OSError) and "getaddrinfo" in str(args.exc_value):
        return  # swallow — retry in discord._send handles it
    # re-raise everything else through the normal logging path
    logger.error(
        "Unhandled exception in thread %s",
        args.thread.name if args.thread else "unknown",
        exc_info=(args.exc_type, args.exc_value, args.exc_tb),
    )


threading.excepthook = _thread_exc_hook
