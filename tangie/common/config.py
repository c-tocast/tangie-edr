"""Configuración validada de Tangie-EDR (pydantic v2).

Nunca se recurre silenciosamente a valores por defecto ante contenido inválido.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from ipaddress import IPv4Network
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_serializer,
    StrictInt,
    field_validator,
    model_validator,
)

from tangie.common.acl import (
    InsecurePathError,
    open_verified_read,
    verify_secure_chain,
)

_log = logging.getLogger(__name__)

MAX_CONFIG_BYTES = 256 * 1024
MAX_TOTAL_ADDRESSES = 4096
_RFC1918 = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_RULE_ID_RE = re.compile(r"TG-[A-Z]{2,4}-[0-9]{3}")


class ConfigError(Exception):
    """Error al cargar o validar la configuración."""


class _Base(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, allow_inf_nan=False
    )


class RetentionConfig(_Base):
    """Retención de datos."""

    days: int = Field(default=30, ge=1, le=3650)
    info_days: int = Field(default=7, ge=1, le=3650)
    alerts_days: int = Field(default=365, ge=1, le=3650)

    @model_validator(mode="after")
    def _check_info_days(self) -> "RetentionConfig":
        if self.info_days > self.days:
            raise ValueError("info_days no puede ser mayor que days.")
        return self


class NetworkConfig(_Base):
    """Monitoreo de red (solo subredes privadas RFC1918).

    Con ``subnets`` vacío (valor por defecto) las subredes se descubren
    automáticamente (``auto_discover``).
    """

    enabled: bool = True
    subnets: tuple[IPv4Network, ...] = Field(default_factory=tuple)
    auto_discover: bool = True
    active_probe: bool = True
    probe_rate_per_second: int = Field(default=20, ge=1, le=20)
    resolve_hostnames: bool = True
    scan_interval_seconds: int = Field(default=300, ge=60, le=86400)

    @field_serializer("subnets")
    def _serialize_subnets(self, value: tuple[IPv4Network, ...]) -> list[str]:
        return [str(net) for net in value]

    @field_validator("subnets", mode="plain")
    @classmethod
    def _parse_subnets(cls, value: Any) -> tuple[IPv4Network, ...]:
        """Convierte cadenas CIDR explícitas a IPv4Network y valida la lista.

        Validador "plain": evita las limitaciones del modo estricto con tipos
        de ``ipaddress`` y aplica aquí todos los límites.
        """
        if not isinstance(value, (list, tuple)):
            raise ValueError("Se esperaba una lista de subredes.")
        if len(value) > 16:
            raise ValueError("Se admiten como máximo 16 subredes.")
        out: list[IPv4Network] = []
        for item in value:
            if isinstance(item, IPv4Network):
                out.append(item)
            elif isinstance(item, str):
                if "/" not in item:
                    raise ValueError(
                        f"La subred '{item}' debe indicar el prefijo explícito (p. ej. /24)."
                    )
                try:
                    out.append(IPv4Network(item))  # estricto: rechaza bits de host
                except ValueError as exc:
                    raise ValueError(f"Subred no válida '{item}': {exc}") from exc
            else:
                raise ValueError("Cada subred debe ser una cadena CIDR.")
        value = tuple(out)
        total = 0
        for i, net in enumerate(value):
            if not any(net.subnet_of(priv) for priv in _RFC1918):
                raise ValueError(
                    f"La subred {net} no está dentro de un rango privado RFC1918."
                )
            if net.num_addresses > 1024:
                raise ValueError(
                    f"La subred {net} es demasiado grande (máximo 1024 direcciones)."
                )
            for other in value[:i]:
                if net.overlaps(other):
                    raise ValueError(f"Las subredes {other} y {net} se solapan o están duplicadas.")
            total += net.num_addresses
        if total > MAX_TOTAL_ADDRESSES:
            raise ValueError(
                f"Total de direcciones ({total}) superior al máximo de {MAX_TOTAL_ADDRESSES}."
            )
        return value


class SysmonConfig(_Base):
    """Opciones de Sysmon.

    ``allowed_sha256`` vacío significa aceptar cualquier Sysmon firmado por
    Microsoft (se registra una advertencia); con hashes, solo esos binarios.
    Con ``check_revocation`` la revocación se consulta solo en caché local
    (sin acceso a la red).
    """

    allowed_sha256: tuple[str, ...] = Field(default=(), max_length=64)
    require_microsoft_signature: bool = True
    check_revocation: bool = False

    @field_validator("allowed_sha256", mode="after")
    @classmethod
    def _validate_hashes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        out: list[str] = []
        for h in value:
            if not _SHA256_RE.fullmatch(h):
                raise ValueError(
                    "Hash SHA-256 no válido: se esperan 64 caracteres hexadecimales."
                )
            out.append(h.upper())
        if len(set(out)) != len(out):
            raise ValueError("Hay hashes SHA-256 duplicados.")
        return tuple(out)

    @model_validator(mode="after")
    def _check_signature_or_hash(self) -> "SysmonConfig":
        if not self.require_microsoft_signature and not self.allowed_sha256:
            raise ValueError(
                "Sin firma Microsoft se requiere al menos un hash en allowed_sha256."
            )
        return self


class VulnerabilityConfig(_Base):
    """Análisis de vulnerabilidades."""

    online_lookups: bool = True
    refresh_hours: int = Field(default=24, ge=1, le=168)


class StorageConfig(_Base):
    """Almacenamiento por lotes."""

    batch_size: int = Field(default=100, ge=1, le=1000)
    batch_timeout_seconds: float = Field(default=2.0, ge=0.1, le=30)
    queue_size: int = Field(default=10000, ge=100, le=200000)
    max_db_mb: int = Field(default=2048, ge=50, le=10240)
    retention_interval_minutes: int = Field(default=360, ge=5, le=1440)


class ServiceConfig(_Base):
    """Opciones del servicio."""

    shutdown_timeout_seconds: int = Field(default=20, ge=5, le=120)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    watchdog_stall_seconds: int = Field(default=120, ge=30, le=3600)


class CollectorsConfig(_Base):
    """Colectores activos (los canales y consultas son constantes del código)."""

    sysmon: bool = True
    security: bool = True
    system: bool = True
    defender: bool = True
    powershell: bool = True
    arp: bool = True
    persistence: bool = True
    tamper: bool = True
    persistence_interval_seconds: int = Field(default=300, ge=60, le=86400)
    tamper_interval_seconds: int = Field(default=30, ge=5, le=3600)


class DetectionConfig(_Base):
    """Motor de detección."""

    enabled: bool = True
    disabled_rule_ids: tuple[str, ...] = Field(default=(), max_length=256)
    alert_dedup_window_seconds: int = Field(default=300, ge=0, le=86400)
    max_correlation_keys: int = Field(default=10000, ge=100, le=100000)

    @field_validator("disabled_rule_ids", mode="after")
    @classmethod
    def _validate_rule_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for rule_id in value:
            if not _RULE_ID_RE.fullmatch(rule_id):
                raise ValueError(
                    f"Identificador de regla no válido {rule_id!r}: se espera p. ej. TG-ABC-001."
                )
        if len(set(value)) != len(value):
            raise ValueError("Hay identificadores de regla duplicados.")
        return value


class IpcConfig(_Base):
    """Límites de la tubería con nombre (el nombre es una constante del código)."""

    max_instances: int = Field(default=4, ge=1, le=16)
    max_request_bytes: int = Field(default=65536, ge=1024, le=1048576)
    max_response_bytes: int = Field(default=1048576, ge=4096, le=8388608)
    read_timeout_seconds: int = Field(default=10, ge=1, le=60)
    idle_timeout_seconds: int = Field(default=60, ge=5, le=600)


class TangieConfig(_Base):
    """Configuración completa."""

    schema_version: StrictInt = 1
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    sysmon: SysmonConfig = Field(default_factory=SysmonConfig)
    vulnerabilities: VulnerabilityConfig = Field(default_factory=VulnerabilityConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    collectors: CollectorsConfig = Field(default_factory=CollectorsConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    ipc: IpcConfig = Field(default_factory=IpcConfig)

    @field_validator("schema_version", mode="after")
    @classmethod
    def _check_schema_version(cls, value: int) -> int:
        if isinstance(value, bool) or value != 1:
            raise ValueError("schema_version debe ser el entero 1.")
        return value


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rechaza claves JSON duplicadas (evita ambigüedad entre parsers)."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Clave duplicada en la configuración: {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"Constante JSON no permitida: {name}")


class InsecureConfigPathError(ConfigError, InsecurePathError):
    """Destino de configuración inseguro (es a la vez ConfigError e InsecurePathError)."""


def _read_limited(path: str, root: str | None, *, secure: bool) -> bytes:
    if secure:
        if root is None:
            raise ConfigError("Se requiere 'root' para verificar la seguridad de la configuración.")
        try:
            fh = open_verified_read(path, root)
        except (InsecurePathError, OSError) as exc:
            raise ConfigError(f"Archivo de configuración inseguro o ilegible: {exc}") from exc
    else:
        try:
            fh = open(path, "rb")
        except OSError as exc:
            raise ConfigError(f"No se pudo leer la configuración: {exc}") from exc
    with fh:
        try:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
        except OSError as exc:
            raise ConfigError(f"No se pudo leer la configuración: {exc}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(
            f"El archivo de configuración excede el máximo de {MAX_CONFIG_BYTES} bytes."
        )
    return raw


def load_config(
    path: str, *, root: str | None, verify_security: bool = True
) -> TangieConfig:
    """Carga y valida la configuración desde ``path``.

    Si el archivo no existe devuelve los valores por defecto. Cualquier otro
    problema (ACL insegura, tamaño, JSON o validación) lanza ``ConfigError``.
    Con ``verify_security`` se exige ``root`` (ancla de confianza) y la lectura
    se hace por un handle verificado.
    """
    if not os.path.lexists(path):
        _log.info("No existe %s; se usa la configuración por defecto.", path)
        return TangieConfig()

    raw = _read_limited(path, root, secure=verify_security)
    try:
        text = raw.decode("utf-8")
        json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        return TangieConfig.model_validate_json(text, strict=True)
    except RecursionError as exc:
        raise ConfigError("La configuración tiene un anidamiento excesivo.") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"La configuración no es UTF-8 válido: {exc}") from exc
    except ValidationError as exc:
        raise ConfigError(f"La configuración no es válida: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"La configuración no es válida: {exc}") from exc


def write_default_config(
    path: str, *, root: str | None = None, verify_security: bool = True
) -> None:
    """Escribe la configuración por defecto de forma atómica.

    No crea directorios: el directorio destino debe existir y, con
    ``verify_security``, superar ``verify_secure_chain`` desde ``root``.
    """
    directory = os.path.dirname(os.path.abspath(path))
    if verify_security:
        if root is None:
            raise ConfigError("Se requiere 'root' para verificar el directorio de destino.")
        try:
            verify_secure_chain(directory, root)
        except InsecurePathError as exc:
            raise InsecureConfigPathError(
                f"Directorio de configuración inseguro: {exc}"
            ) from exc
    text = json.dumps(TangieConfig().model_dump(mode="json"), indent=2, ensure_ascii=False)
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".config-", suffix=".tmp")
    except OSError as exc:
        raise ConfigError(f"No se pudo crear el archivo temporal: {exc}") from exc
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
            raise ConfigError(f"No se pudo escribir la configuración: {exc}") from exc
        raise
