"""Huella de la configuración activa de Sysmon y línea base (detección de deriva).

Sysmon guarda la configuración activa en ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\<driver>\\
Parameters`` (``Rules`` binario y opciones). El SHA-256 de todos sus valores más la altitud del
minifiltro es la "huella de la configuración activa" (``read_rules_fingerprint``). La
línea base es un JSON pequeño, ``data_dir\\sysmon_baseline.json``::

    {"fingerprint": "<64 hex>", "config_sha256": "<64 hex>", "applied_utc": "<ISO 8601>"}

Solo la escribe el paso de aplicación (``tangie.sysmon.apply``, con privilegios); el
servicio y el monitor solo la leen, con ``acl.open_verified_read`` (cadena de directorios y
archivo seguros). Deriva = huella actual distinta de la línea base. Sin línea base el
estado es ``no_baseline`` (informativo, no es manipulación).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Final, Literal

from tangie.common import acl
from tangie.sysmon import BASELINE_FILE_NAME, SYSMON_DRIVER_NAME
from tangie.sysmon.registry import REG_BINARY, RegistryError, RegistryReader, Win32Registry

log = logging.getLogger("tangie.sysmon.configstate")

MAX_RULES_BYTES: Final = 8 * 1024 * 1024
MAX_PARAMETER_VALUES: Final = 256
MAX_BASELINE_BYTES: Final = 4096
_HEX64: Final = re.compile(r"[0-9A-Fa-f]{64}")
_KEYS: Final = frozenset({"fingerprint", "config_sha256", "applied_utc"})

ConfigStateName = Literal["no_baseline", "match", "drift"]


class ConfigStateError(OSError):
    """No se pudo leer la configuración activa o la línea base."""


class BaselineError(ConfigStateError):
    """La línea base existe pero es ilegible, inválida o insegura."""


@dataclass(frozen=True)
class Baseline:
    fingerprint: str  # SHA-256 (mayúsculas) del valor Rules tras aplicar la configuración
    config_sha256: str  # SHA-256 (mayúsculas) del XML aplicado
    applied_utc: str  # ISO 8601 con zona horaria


@dataclass(frozen=True)
class ConfigStatus:
    state: ConfigStateName
    current: str | None  # huella actual (None = valor Rules ausente)
    expected: str | None  # huella de la línea base (None si no hay línea base)


def rules_key_path(driver_name: str = SYSMON_DRIVER_NAME) -> str:
    return f"SYSTEM\\CurrentControlSet\\Services\\{driver_name}\\Parameters"


def read_rules_fingerprint(
    *,
    reg: RegistryReader | None = None,
    driver_name: str = SYSMON_DRIVER_NAME,
    max_bytes: int = MAX_RULES_BYTES,
) -> str | None:
    """Huella (SHA-256, hex en mayúsculas) de la configuración activa; ``None`` si no hay clave.

    Se calcula sobre TODOS los valores de ``SysmonDrv\\Parameters`` (nombre en minúsculas,
    tipo y datos, ordenados por nombre; no solo ``Rules``, para que cambiar p. ej. las opciones
    de hash o ``DnsLookup`` también cuente como deriva) más ``Instances\\Sysmon Instance\\
    Altitude``. Cada valor respeta el tope ``max_bytes``. Las líneas base creadas con la versión
    anterior (solo ``Rules``) hay que volver a crearlas con ``python -I tools\\sysmon_cli.py apply``.

    ``ConfigStateError`` si no se pudo leer (acceso denegado...), si un valor supera el tope o
    ``Rules`` no es binario.
    """
    reader = reg if reg is not None else Win32Registry()
    try:
        values = reader.read_values(rules_key_path(driver_name), max_bytes, MAX_PARAMETER_VALUES)
        altitude = reader.read_value(instance_key_path(driver_name), "Altitude", max_bytes)
    except RegistryError as exc:
        raise ConfigStateError(f"No se pudo leer la configuración activa de Sysmon: {exc}") from exc
    if values is None:
        return None
    rules = values.get("Rules")
    if rules is not None and rules.type != REG_BINARY:
        raise ConfigStateError("El valor Rules de Sysmon no es binario.")
    items = [(name.casefold(), v.type, v.data) for name, v in values.items()]
    if altitude is not None:
        items.append(("instances\\sysmon instance\\altitude", altitude.type, altitude.data))
    items.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    for name, kind, data in items:
        raw_name = name.encode("utf-16-le")
        digest.update(len(raw_name).to_bytes(4, "little") + raw_name)
        digest.update(int(kind).to_bytes(4, "little"))
        digest.update(len(data).to_bytes(8, "little") + data)
    return digest.hexdigest().upper()


def instance_key_path(driver_name: str = SYSMON_DRIVER_NAME) -> str:
    return f"SYSTEM\\CurrentControlSet\\Services\\{driver_name}\\Instances\\Sysmon Instance"


# --- línea base ----------------------------------------------------------------


def baseline_path(data_dir: str) -> str:
    return os.path.join(data_dir, BASELINE_FILE_NAME)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"clave duplicada: {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"constante JSON no permitida: {name}")


def _validate(obj: object) -> Baseline:
    if not isinstance(obj, dict) or set(obj) != _KEYS:
        raise ValueError("claves inesperadas")
    fp, cfg, when = obj["fingerprint"], obj["config_sha256"], obj["applied_utc"]
    for value in (fp, cfg):
        if not isinstance(value, str) or not _HEX64.fullmatch(value):
            raise ValueError("hash no válido")
    if not isinstance(when, str) or len(when) > 64:
        raise ValueError("fecha no válida")
    parsed = datetime.fromisoformat(when)
    if parsed.tzinfo is None:
        raise ValueError("la fecha debe incluir zona horaria")
    return Baseline(fp.upper(), cfg.upper(), when)


def read_baseline(
    data_dir: str,
    root: str,
    *,
    opener: Callable[[str, str], Any] = acl.open_verified_read,
) -> Baseline | None:
    """Lee la línea base; ``None`` si no existe. ``BaselineError`` si es inválida/insegura."""
    path = baseline_path(data_dir)
    if not os.path.lexists(path):
        return None
    try:
        fh = opener(path, root)
    except (acl.InsecurePathError, OSError) as exc:
        raise BaselineError(f"Línea base de Sysmon insegura o ilegible: {exc}") from exc
    with fh:
        try:
            raw = fh.read(MAX_BASELINE_BYTES + 1)
        except OSError as exc:
            raise BaselineError(f"No se pudo leer la línea base de Sysmon: {exc}") from exc
    if len(raw) > MAX_BASELINE_BYTES:
        raise BaselineError("La línea base de Sysmon es demasiado grande.")
    try:
        obj = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
        )
        return _validate(obj)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise BaselineError(f"La línea base de Sysmon no es válida: {exc}") from exc


def write_baseline(
    data_dir: str,
    root: str,
    baseline: Baseline,
    *,
    verify_security: bool = True,
    chain: Callable[[str, str], None] = acl.verify_secure_chain,
    verify_path: Callable[[str], None] = acl.verify_secure_path,
) -> str:
    """Escribe la línea base de forma atómica (temporal + ``os.replace``). Devuelve la ruta.

    Solo debe llamarla el paso de aplicación. Con ``verify_security`` el directorio de
    destino debe superar ``verify_secure_chain`` desde ``root`` y el archivo final
    ``verify_secure_path``.
    """
    _validate(
        {
            "fingerprint": baseline.fingerprint,
            "config_sha256": baseline.config_sha256,
            "applied_utc": baseline.applied_utc,
        }
    )
    directory = os.path.abspath(data_dir)
    if verify_security:
        try:
            chain(directory, root)
        except (acl.InsecurePathError, OSError) as exc:
            raise BaselineError(f"Directorio de datos inseguro: {exc}") from exc
    path = baseline_path(directory)
    text = json.dumps(
        {
            "fingerprint": baseline.fingerprint,
            "config_sha256": baseline.config_sha256,
            "applied_utc": baseline.applied_utc,
        },
        indent=2,
    )
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".sysmon-baseline-", suffix=".tmp")
    except OSError as exc:
        raise BaselineError(f"No se pudo crear el archivo temporal: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise BaselineError(f"No se pudo escribir la línea base: {exc}") from exc
        raise
    if verify_security:
        try:
            verify_path(path)
        except (acl.InsecurePathError, OSError) as exc:
            raise BaselineError(f"La línea base escrita no es segura: {exc}") from exc
    return path


def evaluate(current: str | None, baseline: Baseline | None) -> ConfigStatus:
    """Compara la huella actual con la línea base."""
    if baseline is None:
        return ConfigStatus("no_baseline", current, None)
    cur = None if current is None else current.upper()
    state: ConfigStateName = "match" if cur == baseline.fingerprint else "drift"
    return ConfigStatus(state, cur, baseline.fingerprint)
