"""Integridad de la instalación de Tangie (id 8 del monitor de manipulación).

Solo se comprueba una instalación congelada bajo Program Files. Se calcula un manifiesto
SHA-256 de:

* los ejecutables de cualquier carpeta de ``install_dir`` (``.exe``, ``.dll``, ``.pyd``, ``.sys``,
  incluida ``_internal\\``),
* todos los archivos de ``resources\\`` (reglas, XML de Sysmon, configuración por defecto, manifiesto
  de expresiones regulares),
* ``install_manifest.json`` y TODA ruta que liste el manifiesto entregado.

Además se recorre ``install_dir`` entero (acotado, sin seguir enlaces ni uniones) para detectar
ARCHIVOS AÑADIDOS de cualquier tipo. Se toma una primera instantánea al iniciar y cada 10 min se
compara con ella y con el manifiesto entregado.

``install_manifest.json`` (lo generará H4)::

    {"version": 1, "files": {"Tangie.exe": "<SHA-256 hex>", "_internal/tangie/resources/rules/x.yml": "<SHA-256>"}}

Claves: rutas relativas a ``install_dir``, con ``/``, sin ``..`` ni unidad ni ``\\``; la
comparación no distingue mayúsculas. Se valida: versión 1, sin claves duplicadas, hashes de 64
caracteres hexadecimales, como máximo ``max_files`` entradas.

Contrato con H4: el manifiesto vive en la misma carpeta protegida que los binarios, así que por sí
solo no autentica nada (quien pueda reescribir un binario puede reescribirlo). Su autenticidad la
da el instalador/ejecutable FIRMADO: el ejecutable principal (firmado con Authenticode) debe
llevar incrustado el SHA-256 del manifiesto y el servicio comprobarlo, o el manifiesto debe ir
firmado. Hasta entonces el manifiesto solo protege contra cambios accidentales y contra un
atacante que no pueda modificarlo; la comparación con la primera instantánea sigue detectando
cualquier cambio posterior al arranque.

Un archivo que pasa de legible a ilegible cuenta como modificado (un bloqueo exclusivo hace
imposible comprobarlo); un bloqueo pasajero de un antivirus puede dar un falso positivo.
"""

from __future__ import annotations

import json
import os
import ntpath
from dataclasses import dataclass, field
from typing import Any, Callable, Final

from tangie.common import acl, win32util, winpaths
from tangie.common.paths import TangiePaths

MAX_INTEGRITY_FILES: Final = 20000
MAX_INTEGRITY_FILE_BYTES: Final = 256 * 1024 * 1024
MAX_MANIFEST_BYTES: Final = 4 * 1024 * 1024
MAX_WALK_DEPTH: Final = 16
MANIFEST_NAME: Final = "install_manifest.json"
DEV_MODE_REASON: Final = "integridad de la instalación no comprobada (modo desarrollo)"
UNPLACED_REASON: Final = "integridad de la instalación no comprobada (fuera de Program Files)"
# Todo lo que puede llevar código o configuración que el programa carga: además de
# los binarios, los archivos de PyInstaller (_internal\), Python y datos de recursos.
_EXECUTABLE_SUFFIXES: Final = frozenset({
    ".exe", ".dll", ".pyd", ".sys", ".ocx", ".cpl",
    ".zip", ".pyz", ".pkg", ".pyc", ".py", ".pth",
    ".json", ".yml", ".yaml", ".xml", ".toml", ".cfg", ".ini", ".manifest", ".cat",
})
SENT_INSECURE: Final = "!insecure"
SENT_UNREADABLE: Final = "!unreadable"
_SENTINELS: Final = frozenset({SENT_INSECURE, SENT_UNREADABLE})
_HEX64: Final = frozenset("0123456789abcdefABCDEF")


class IntegrityAborted(Exception):
    """La comprobación se interrumpió porque se pidió parar."""


@dataclass(frozen=True)
class IntegrityChange:
    path: str  # ruta completa
    key: str  # clave del manifiesto (en minúsculas)
    kind: str  # modified | added | removed | insecure | manifest
    expected: str
    actual: str

    @property
    def detail(self) -> str:
        return {
            "modified": "archivo de Tangie modificado",
            "added": "archivo de Tangie añadido",
            "removed": "archivo de Tangie eliminado",
            "insecure": "permisos inseguros en un archivo de Tangie",
            "manifest": "install_manifest.json inválido",
        }[self.kind]


@dataclass
class Collected:
    hashes: dict[str, str] = field(default_factory=dict)  # clave -> SHA-256 o marcador
    where: dict[str, str] = field(default_factory=dict)  # clave -> ruta completa
    listing: set[str] = field(default_factory=set)  # todas las claves de archivos presentes


def _is_under(path: str, root: str) -> bool:
    p, r = ntpath.normcase(ntpath.abspath(path)), ntpath.normcase(ntpath.abspath(root))
    try:
        return ntpath.commonpath([p, r]) == r and p != r
    except ValueError:
        return False


def _valid_key(key: str) -> bool:
    if not key or key != key.strip() or "\\" in key or ":" in key or key.startswith("/"):
        return False
    return all(part not in ("", ".", "..") and part[-1] not in (". ") for part in key.split("/"))


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"clave duplicada: {key!r}")
        out[key] = value
    return out


def parse_install_manifest(raw: bytes, max_files: int = MAX_INTEGRITY_FILES) -> dict[str, tuple[str, str]]:
    """Valida el manifiesto. Devuelve clave en minúsculas -> (clave original, SHA-256 en mayúsculas)."""
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    if not isinstance(obj, dict) or obj.get("version") != 1 or set(obj) != {"version", "files"}:
        raise ValueError("formato")
    files = obj["files"]
    if not isinstance(files, dict) or len(files) > max_files:
        raise ValueError("lista de archivos")
    clean: dict[str, tuple[str, str]] = {}
    for key, digest in files.items():
        if not isinstance(key, str) or not _valid_key(key):
            raise ValueError("clave no válida")
        if not isinstance(digest, str) or len(digest) != 64 or not set(digest) <= _HEX64:
            raise ValueError("hash no válido")
        folded = key.casefold()
        if folded in clean:
            raise ValueError("clave duplicada (sin distinguir mayúsculas)")
        clean[folded] = (key, digest.upper())
    return clean


class InstallIntegrity:
    """Manifiesto SHA-256 de la instalación y comparación con la primera instantánea."""

    def __init__(
        self,
        install_dir: str,
        resources_dir: str,
        anchor: str,
        *,
        opener: Callable[[str, str], Any] = acl.open_verified_read,
        max_files: int = MAX_INTEGRITY_FILES,
    ) -> None:
        self._install = install_dir
        self._resources = resources_dir
        self._anchor = anchor
        self._opener = opener
        self._max_files = max_files
        if _is_under(resources_dir, install_dir):
            rel = os.path.relpath(resources_dir, install_dir).replace("\\", "/")
            self._res_prefix = rel.casefold() + "/"
            self._res_inside = True
        else:
            self._res_prefix = "resources/"
            self._res_inside = False
        self._snapshot: Collected | None = None
        self._shipped: dict[str, tuple[str, str]] | None = None
        self._shipped_error = False
        self.unreadable = 0
        self.truncated = False

    # -- recolección ----------------------------------------------------------------

    def _walk(self, root: str, prefix: str, listing: dict[str, str], should_stop: Callable[[], bool] | None) -> None:
        stack: list[tuple[str, str, int]] = [(root, prefix, 0)]
        while stack:
            if should_stop is not None and should_stop():
                raise IntegrityAborted
            directory, pre, depth = stack.pop()
            try:
                with os.scandir(directory) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                if directory == root:
                    raise OSError(f"No se pudo enumerar la instalación: {exc}") from exc
                self.unreadable += 1
                continue
            for entry in entries:
                rel = pre + entry.name
                is_real_dir = entry.is_dir(follow_symlinks=False) and not entry.is_junction()
                if is_real_dir:
                    if depth < MAX_WALK_DEPTH:
                        stack.append((entry.path, rel + "/", depth + 1))
                    else:
                        self.truncated = True
                    continue
                # archivos, enlaces simbólicos y uniones: se listan (no se siguen)
                if len(listing) >= self._max_files:
                    self.truncated = True
                    return
                listing[rel.casefold()] = entry.path

    def _hash(self, path: str) -> str:
        try:
            with self._opener(path, self._anchor) as fh:
                return win32util.sha256_open_file(fh, MAX_INTEGRITY_FILE_BYTES)
        except acl.InsecurePathError:
            return SENT_INSECURE
        except (OSError, ValueError):
            return SENT_UNREADABLE

    def _is_hashed(self, key: str) -> bool:
        # SEC-16: se calcula el hash de TODO archivo (los topes del recorrido ya acotan el trabajo);
        # una lista de extensiones dejaría fuera lo que un atacante nombre de otra forma.
        return True

    def collect(self, should_stop: Callable[[], bool] | None = None) -> Collected:
        """Recorre y calcula el manifiesto. ``IntegrityAborted`` si ``should_stop()`` pasa a verdadero."""
        self.unreadable = 0
        self.truncated = False
        listing: dict[str, str] = {}
        self._walk(self._install, "", listing, should_stop)
        if not self._res_inside and os.path.isdir(self._resources):
            self._walk(self._resources, self._res_prefix, listing, should_stop)
        out = Collected(listing=set(listing))
        wanted = {k for k in listing if self._is_hashed(k)}
        if self._shipped:
            wanted |= {k for k in self._shipped if k in listing}  # solo se calculan los presentes
        for key in sorted(wanted):
            if should_stop is not None and should_stop():
                raise IntegrityAborted
            path = listing[key]
            value = self._hash(path)
            if value == SENT_UNREADABLE:
                self.unreadable += 1
            out.hashes[key] = value
            out.where[key] = path
        for key, path in listing.items():
            out.where.setdefault(key, path)
        return out

    def _load_shipped(self) -> None:
        path = os.path.join(self._install, MANIFEST_NAME)
        self._shipped, self._shipped_error = None, False
        if not os.path.lexists(path):
            return
        try:
            with self._opener(path, self._anchor) as fh:
                raw = fh.read(MAX_MANIFEST_BYTES + 1)
            if len(raw) > MAX_MANIFEST_BYTES:
                raise ValueError("demasiado grande")
            self._shipped = parse_install_manifest(raw, self._max_files)
        except (acl.InsecurePathError, OSError, ValueError, KeyError, TypeError, AttributeError):
            self._shipped_error = True

    # -- comparación ----------------------------------------------------------------

    def start(self, should_stop: Callable[[], bool] | None = None) -> list[IntegrityChange]:
        """Primera instantánea; devuelve lo que difiere del manifiesto entregado (y lo inseguro)."""
        self._load_shipped()
        snapshot = self.collect(should_stop)
        self._snapshot = snapshot
        changes: list[IntegrityChange] = []
        if self._shipped_error:
            changes.append(
                IntegrityChange(os.path.join(self._install, MANIFEST_NAME), MANIFEST_NAME, "manifest", "", "")
            )
        for key, value in snapshot.hashes.items():
            if value == SENT_INSECURE:
                changes.append(IntegrityChange(snapshot.where[key], key, "insecure", "solo administradores", "inseguro"))
        changes.extend(self._against_shipped(snapshot))
        return changes

    def _against_shipped(self, current: Collected) -> list[IntegrityChange]:
        out: list[IntegrityChange] = []
        if not self._shipped:
            return out
        for key, (original, expected) in self._shipped.items():
            if key == MANIFEST_NAME:
                continue
            actual = current.hashes.get(key)
            path = current.where.get(key) or os.path.join(self._install, *original.split("/"))
            if actual is None:
                out.append(IntegrityChange(path, key, "removed", expected, ""))
            elif actual == SENT_INSECURE:
                continue  # ya se notifica como "insecure"
            elif actual != expected:
                out.append(IntegrityChange(path, key, "modified", expected, actual))
        return out

    def check(self, should_stop: Callable[[], bool] | None = None) -> list[IntegrityChange]:
        """Compara con la primera instantánea y con el manifiesto entregado."""
        if self._snapshot is None:
            return self.start(should_stop)
        snap = self._snapshot
        current = self.collect(should_stop)
        changes: list[IntegrityChange] = []
        for key, value in current.hashes.items():
            base = snap.hashes.get(key)
            if value == SENT_INSECURE:
                changes.append(IntegrityChange(current.where[key], key, "insecure", "solo administradores", "inseguro"))
            elif base is None:
                changes.append(IntegrityChange(current.where[key], key, "added", "", value))
            elif base in _SENTINELS:
                if value not in _SENTINELS:
                    # Primera lectura fiable (p. ej. un antivirus lo tenía bloqueado al
                    # arrancar): pasa a ser la referencia, así los cambios POSTERIORES se
                    # detectan. Que ya estuviera alterado antes lo cubre el manifiesto
                    # firmado de la instalación (H4), no esta instantánea.
                    snap.hashes[key] = value
                continue
            elif value != base:  # incluye legible -> ilegible
                changes.append(IntegrityChange(current.where[key], key, "modified", base, value))
        for key in sorted(current.listing - snap.listing - set(current.hashes)):
            changes.append(IntegrityChange(current.where[key], key, "added", "", ""))
        for key, base in snap.hashes.items():
            if key not in current.hashes and key not in current.listing and base not in _SENTINELS:
                changes.append(
                    IntegrityChange(snap.where.get(key, key), key, "removed", base, "")
                )
        changes.extend(self._against_shipped(current))
        return changes


def build_integrity(
    paths: TangiePaths,
    *,
    frozen: bool,
    program_files: Callable[[], str] = winpaths.program_files_dir,
) -> tuple[InstallIntegrity | None, str]:
    """(comprobador, motivo de salud). Sin comprobador, el motivo explica por qué."""
    if not frozen:
        return None, DEV_MODE_REASON
    try:
        root = program_files()
    except OSError:
        return None, UNPLACED_REASON
    if not _is_under(paths.install_dir, root):
        return None, UNPLACED_REASON
    return InstallIntegrity(paths.install_dir, paths.resources_dir, root), ""
