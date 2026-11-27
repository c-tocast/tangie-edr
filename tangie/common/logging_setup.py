"""Configuración de registro (logging) con rotación de archivos."""

from __future__ import annotations

import logging
import os
import time
import unicodedata
from logging.handlers import RotatingFileHandler

from tangie.common.acl import InsecurePathError, verify_secure_chain

_HANDLER_TAG = "_tangie_file_handler"


_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})
_LINE_SEPARATORS = frozenset({"\u2028", "\u2029"})


def _escape_char(c: str) -> str:
    """Escapa caracteres de control, formato, sustitutos, uso privado y no asignados.

    Incluye los separadores de línea Unicode U+2028/U+2029.
    """
    if c in _LINE_SEPARATORS or unicodedata.category(c) in _ESCAPED_CATEGORIES:
        cp = ord(c)
        return f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}"
    return c


class _UtcFormatter(logging.Formatter):
    """Formateador con marcas de tiempo ISO 8601 UTC y sin inyección de líneas."""

    converter = time.gmtime

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        ts = self.converter(record.created)
        return time.strftime("%Y-%m-%dT%H:%M:%S", ts) + f".{int(record.msecs):03d}Z"

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record).replace("\\", "\\\\")
        return "".join(_escape_char(c) for c in text)


def configure_logging(
    logs_dir: str,
    name: str = "tangie",
    level: int = logging.INFO,
    *,
    verify_security: bool = True,
    root: str | None = None,
) -> logging.Logger:
    """Configura el logger ``name`` con rotación (5 MB x 5). Es idempotente.

    No crea directorios: ``logs_dir`` debe existir y, con ``verify_security``,
    superar ``verify_secure_chain`` desde ``root``; si no, ``InsecurePathError``.
    """
    if not os.path.isdir(logs_dir):
        raise InsecurePathError(f"El directorio de logs no existe: '{logs_dir}'")
    if verify_security:
        if root is None:
            raise InsecurePathError("Se requiere 'root' para verificar el directorio de logs.")
        verify_secure_chain(logs_dir, root)

    logger = logging.getLogger(name)
    logger.setLevel(level)
    target = os.path.normcase(os.path.abspath(os.path.join(logs_dir, f"{name}.log")))

    for h in logger.handlers:
        if getattr(h, _HANDLER_TAG, None) == target:
            h.setLevel(level)
            return logger

    handler = RotatingFileHandler(
        target, maxBytes=5 * 1024 * 1024, backupCount=5,
        encoding="utf-8", errors="backslashreplace",
    )
    handler.setLevel(level)
    handler.setFormatter(_UtcFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    setattr(handler, _HANDLER_TAG, target)
    logger.addHandler(handler)
    return logger
