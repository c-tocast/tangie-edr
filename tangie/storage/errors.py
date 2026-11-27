"""Excepciones del almacenamiento (módulo hoja para evitar importaciones circulares)."""

from __future__ import annotations


class StorageError(Exception):
    """Error del almacenamiento (base de datos, migraciones, consultas)."""


class InvalidQueryError(StorageError, ValueError):
    """Parámetro de consulta o cursor no válido (error del llamador, no de la base)."""


class AlertNotFoundError(StorageError):
    """La alerta indicada no existe."""


class StaleVersionError(StorageError):
    """La alerta cambió desde que se leyó (versión desactualizada)."""


class InvalidTransitionError(StorageError):
    """Transición de estado de alerta no permitida."""


def is_disk_full(exc: BaseException) -> bool:
    """True si ``exc`` es SQLITE_FULL (base llena por ``max_page_count`` o disco lleno)."""
    import sqlite3

    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) == sqlite3.SQLITE_FULL
    return isinstance(exc, sqlite3.Error) and "disk is full" in str(exc).lower()
