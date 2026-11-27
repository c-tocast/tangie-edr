"""Rutas de la aplicación y utilidades seguras para componer rutas."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from tangie.common.winpaths import program_data_dir

APP_NAME = "Tangie-EDR"

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass(frozen=True)
class TangiePaths:
    """Conjunto de rutas usadas por la aplicación."""

    install_dir: str
    resources_dir: str
    data_root: str
    data_dir: str
    logs_dir: str
    config_path: str
    db_path: str


def get_paths() -> TangiePaths:
    """Calcula las rutas de la aplicación sin usar variables de entorno."""
    data_root = os.path.join(program_data_dir(), APP_NAME)
    data_dir = os.path.join(data_root, "data")
    if getattr(sys, "frozen", False):
        install_dir = os.path.dirname(sys.executable)
        meipass = getattr(sys, "_MEIPASS", install_dir)
        resources_dir = os.path.join(meipass, "tangie", "resources")
    else:
        install_dir = str(_REPO_ROOT)
        resources_dir = str(_REPO_ROOT / "tangie" / "resources")
    return TangiePaths(
        install_dir=install_dir,
        resources_dir=resources_dir,
        data_root=data_root,
        data_dir=data_dir,
        logs_dir=os.path.join(data_root, "logs"),
        config_path=os.path.join(data_root, "config.json"),
        db_path=os.path.join(data_dir, "tangie.db"),
    )


_FORBIDDEN_CHARS = frozenset('<>:"|?*')
_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"COM{c}" for c in "0123456789¹²³"]
    + [f"LPT{c}" for c in "0123456789¹²³"]
)


def _validate_component(comp: str) -> None:
    """Rechaza componentes de ruta peligrosos en Windows."""
    if comp in ("", ".", ".."):
        raise ValueError(f"Componente de ruta no permitido: {comp!r}")
    if any(c in _FORBIDDEN_CHARS or ord(c) < 32 or ord(c) == 127 for c in comp):
        raise ValueError(f"Caracteres no permitidos en el componente: {comp!r}")
    if comp[-1] in (".", " "):
        raise ValueError(f"El componente no puede terminar en punto o espacio: {comp!r}")
    if "~" in comp:
        raise ValueError(f"Nombres cortos 8.3 no permitidos: {comp!r}")
    stem = comp.split(".", 1)[0].rstrip(" ").upper()
    if stem in _RESERVED_NAMES:
        raise ValueError(f"Nombre de dispositivo reservado: {comp!r}")


def safe_join(base: str, *parts: str) -> str:
    """Une ``parts`` a ``base`` garantizando que el resultado no escape de ``base``.

    Valida cada componente (separadores de barra y barra invertida), rechazando
    rutas absolutas, unidades, UNC, prefijos de ruta extendida, flujos alternos,
    nombres reservados, nombres 8.3 y cualquier escape (incluidos enlaces
    simbólicos
    y uniones). Devuelve la ruta resuelta.
    """
    for part in parts:
        if not isinstance(part, str):
            raise ValueError("Componente de ruta no válido.")
        for comp in part.replace("/", "\\").split("\\"):
            _validate_component(comp)
    base_real = os.path.realpath(base)
    candidate = os.path.realpath(os.path.join(base_real, *parts))
    base_n, cand_n = os.path.normcase(base_real), os.path.normcase(candidate)
    try:
        common = os.path.commonpath([base_n, cand_n])
    except ValueError as exc:
        raise ValueError("La ruta resultante escapa del directorio base.") from exc
    if common != base_n:
        raise ValueError("La ruta resultante escapa del directorio base.")
    return candidate
