"""Structured JSON-lines export for downstream SIEM ingestion.

Writes one JSON object per line to a caller-specified file, using
`python-json-logger` (the optional `siem` extra: `pip install
"agentwatch-monitor[siem]"`). This deliberately does not target or know
about any specific SIEM product (Splunk, Elastic, Datadog, ...) -- a
JSON-lines file is the standard hand-off point every log-forwarding agent
already knows how to tail and parse, so agentwatch's job stops at
producing clean structured output, not at owning the transport.

Import path note: `python-json-logger` restructured its module layout in
the 2.0.7 release, moving the real (non-deprecated) `JsonFormatter` from
`pythonjsonlogger.jsonlogger` to `pythonjsonlogger.json`. `pyproject.toml`
pins `python-json-logger>=2.0.0` with no upper bound, so a fresh install
gets the new path (confirmed against the real 4.1.0 package on PyPI as of
this writing), but the >=2.0.0 floor technically allows an older 2.0.x
release that predates the split. Both import paths are tried so this
works either way rather than assuming the newest layout.
"""

from __future__ import annotations

import errno
import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .detectors.base import Severity

if TYPE_CHECKING:
    from .detectors.base import Warning

_SEVERITY_TO_LOG_LEVEL = {
    Severity.LOW: logging.INFO,
    Severity.MEDIUM: logging.WARNING,
    Severity.HIGH: logging.ERROR,
    Severity.CRITICAL: logging.CRITICAL,
}


class SiemExportError(RuntimeError):
    """Raised when SIEM export is requested but the `siem` extra isn't installed."""


class _FileHandler(logging.FileHandler):
    """A FileHandler that keeps write errors instead of printing a
    `--- Logging error ---` traceback (a full disk, a revoked mount), and
    whose close() never raises.

    Writes are unbuffered: a buffered stream keeps a line whose flush failed
    and writes it later, next to its retry. A disk that fills mid-line leaves
    part of it behind (`_torn`); the next line then starts on a new line.
    """

    error: OSError | None = None  # the first one, kept for good
    last_error: Exception | None = None  # of the latest write, None if it worked
    _torn = False

    def __init__(self, path: Path, *, wait: bool) -> None:
        self._wait = wait  # for a FIFO's reader, on open; used by super().__init__
        super().__init__(path, mode="a", encoding="utf-8")

    def _opener(self, path: str, flags: int) -> int:
        """Without `wait`, a FIFO that has no reader fails at once (ENXIO).
        Only the open is non-blocking: writes then go out whole."""
        if self._wait or not hasattr(os, "O_NONBLOCK"):
            return os.open(path, flags, 0o666)
        fd = os.open(path, flags | os.O_NONBLOCK, 0o666)
        os.set_blocking(fd, True)
        return fd

    def _open(self):
        # A line may also have been cut by an earlier run or handler. Only a
        # regular file is read (reading a FIFO would take its data).
        if Path(self.baseFilename).is_file():
            try:
                with open(self.baseFilename, "rb") as f:
                    if f.seek(0, os.SEEK_END):
                        f.seek(-1, os.SEEK_END)
                        self._torn = f.read(1) != b"\n"
            except OSError:  # write-only: a blank line at worst, never a merged one
                self._torn = os.path.getsize(self.baseFilename) > 0
        return open(self.baseFilename, "ab", buffering=0, opener=self._opener)

    def emit(self, record: logging.LogRecord) -> None:
        self.last_error = None
        try:
            data = (self.format(record) + self.terminator).encode("utf-8")
            if self.stream is None:
                self.stream = self._open()
            if self._torn:
                data = b"\n" + data
            while data:
                written = self.stream.write(data)
                if not written:
                    raise OSError(errno.EAGAIN, os.strerror(errno.EAGAIN))
                self._torn = data[written - 1:written] != b"\n"
                data = data[written:]
        except Exception:
            self.handleError(record)

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (logging API)
        exc = sys.exc_info()[1]
        self.last_error = exc
        if self.error is None:
            self.error = exc if isinstance(exc, OSError) else OSError(str(exc))
        # A full disk or a busy pipe recovers on the same handle. After any
        # other I/O error (a stale mount) it may not: the next write reopens.
        if (isinstance(exc, OSError) and self.stream is not None
                and exc.errno not in (errno.ENOSPC, errno.EDQUOT, errno.EAGAIN)):
            stream, self.stream = self.stream, None
            try:
                stream.close()
            except OSError:
                pass

    def close(self) -> None:
        try:
            super().close()
        except OSError as exc:
            if self.error is None:
                self.error = exc


def _import_json_formatter():
    try:
        from pythonjsonlogger.json import JsonFormatter

        return JsonFormatter
    except ImportError:
        pass
    try:
        from pythonjsonlogger.jsonlogger import JsonFormatter

        return JsonFormatter
    except ImportError as exc:
        raise SiemExportError(
            "SIEM export requires the 'siem' extra: "
            'pip install "agentwatch-monitor[siem]"'
        ) from exc


class SiemLogger:
    """Appends one JSON object per `Warning` to a JSON-lines file.

    One instance owns one open file handle; call `close()` when done
    (or use as a context manager) to flush and release it. Safe to point
    multiple runs at the same path -- opens in append mode, matching how
    every real log-forwarding agent expects a log file to behave.
    """

    def __init__(
        self,
        path: Path,
        *,
        agent_type: str | None = None,
        session_id: str | None = None,
        source_log: str | None = None,
        wait: bool = True,
    ) -> None:
        """*wait*: opening a FIFO waits for its reader. The live dashboards
        pass False: they open (and reopen) it on the UI loop."""
        json_formatter_cls = _import_json_formatter()

        self.path = Path(path)
        self._agent_type = agent_type
        self._session_id = session_id
        self._source_log = source_log

        # A dedicated, non-propagating logger per instance (keyed by the
        # resolved absolute path) so this never collides with the root
        # logger or another SiemLogger instance's handlers, and so
        # repeated construction against the same path in one process
        # doesn't accumulate duplicate handlers.
        logger_name = f"agentwatch.siem.{self.path.resolve()}"
        self._logger = logging.getLogger(logger_name)
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handler = _FileHandler(self.path, wait=wait)
        handler.setFormatter(
            # `fmt` controls which LogRecord attributes are extracted at all
            # (JsonFormatter's field set is NOT "everything on the record"
            # by default -- confirmed live: omitting %(levelname)s here
            # silently drops severity from every output line). `message` is
            # always included regardless of fmt.
            json_formatter_cls(
                "%(levelname)s %(message)s",
                rename_fields={"levelname": "severity"},
                timestamp=True,
            )
        )
        # Swapped only once the new file is open: `watch-all` has one
        # SiemLogger per agent on the same path, sharing the newest handler,
        # and a failed open must leave the others theirs.
        for old in list(self._logger.handlers):
            old.close()
            self._logger.removeHandler(old)
        self._logger.addHandler(handler)
        self._handler = handler

    def log_warning(
        self, warning: "Warning", suppressed: dict[str, str] | None = None
    ) -> Exception | None:
        """Append one JSON line for *warning*. *suppressed* ({source, reason})
        marks a finding an ignore.toml entry suppressed; it is still exported.

        Returns None once the line is written, else why it was not (never
        raises)."""
        payload: dict[str, Any] = {
            "event_type": "agentwatch.warning",
            "category": warning.category.value,
            "signal": warning.signal,
            "is_security": warning.is_security,
            "agent_type": self._agent_type,
            "session_id": self._session_id,
            "source_log": self._source_log,
            "details": warning.details,
        }
        if warning.suggestion:
            payload["suggestion"] = warning.suggestion
        if warning.tokens is not None:  # absent, not 0, when unknown
            payload["tokens"] = warning.tokens
        if warning.cost_usd is not None:
            payload["cost_usd"] = round(warning.cost_usd, 4)
        if suppressed is not None:
            payload["suppressed"] = suppressed
        # warning.severity drives the "severity" field via the rename_fields
        # mapping above (levelname -> severity), set from the log level.
        # Not self._handler: another SiemLogger on this path may have replaced it.
        handler = next(iter(self._logger.handlers), None)
        if handler is None:
            return OSError("SIEM log is closed")
        self._logger.log(_SEVERITY_TO_LOG_LEVEL[warning.severity], warning.message, extra=payload)
        return handler.last_error

    def log_report_summary(
        self,
        report_type: str,
        score: float,
        warning_count: int,
        security_stats: dict[str, int] | None = None,
        security_status: str | None = None,
    ) -> None:
        """Append one summary line for a completed `check`/`security-scan` run.

        `security_stats`, when provided, carries the 4 raw per-action
        security-stat counters (`SessionStats.credential_accesses` /
        `.privilege_commands` / `.network_connections` /
        `.injection_attempts` -- see `parser/models.py`'s design-decision
        comment: raw pattern-match counts, not detector-fired counts).
        Optional and additive -- omitting it reproduces the exact prior
        summary line unchanged.
        """
        extra = {
            "event_type": "agentwatch.report_summary",
            "report_type": report_type,
            "score": score,
            "warning_count": warning_count,
            "agent_type": self._agent_type,
            "session_id": self._session_id,
            "source_log": self._source_log,
        }
        if security_stats is not None:
            extra["security_stats"] = security_stats
        if security_status is not None:  # the verdict tier, after any suppression floor
            extra["security_status"] = security_status

        self._logger.info(
            f"{report_type} report: score={score} warnings={warning_count}",
            extra=extra,
        )

    @property
    def error(self) -> OSError | None:
        """The first write error (OSError), or None. Writes never raise: a
        failed line is dropped and its error kept here to report once."""
        return self._handler.error

    def close(self) -> None:
        """Flush and release the file. Never raises; see `error`."""
        self._handler.close()
        self._logger.removeHandler(self._handler)

    def __enter__(self) -> "SiemLogger":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
