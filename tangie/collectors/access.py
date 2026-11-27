"""Comprobación de los permisos de escritura de un canal de eventos.

El descriptor de seguridad de un canal (``EvtChannelConfigAccess``, formato SDDL) dice
quién puede escribir eventos en él. Un canal escribible por cuentas sin privilegios puede
llenarse de eventos falsos (ver ``validate.py``). Esta comprobación es informativa para
``System``, ``Microsoft-Windows-PowerShell/Operational`` y Defender (su ACL por defecto lo
permite) y es una alteración (estado "degradado") en Security y Sysmon.

El SDDL NO se analiza a mano: se convierte con
``ConvertStringSecurityDescriptorToSecurityDescriptor`` y se recorren las ACE reales de la
DACL (así las banderas, alias y formas raras las interpreta Windows, no este código):

* DACL nula (``D:NO_ACCESS_CONTROL``, también con banderas como ``D:PNO_ACCESS_CONTROL``):
  todos pueden escribir.
* ACE de permiso ``ACCESS_ALLOWED`` y ``ACCESS_ALLOWED_OBJECT``: cuentan si su máscara incluye
  escritura: 0x2 (escribir en el canal), 0x40 (eliminar hijos), ``GENERIC_WRITE``
  (0x40000000) o ``GENERIC_ALL`` (0x10000000); las máscaras de ``FA``/``FW``/``KA``/``KW``
  contienen 0x2. Las ACE de denegación se ignoran (se asume el caso más pesimista).
* ACE condicionales o de devolución de llamada (XA, XD, ZA...), tipos desconocidos o una
  conversión fallida: descriptor inválido (fallo seguro: en Security/Sysmon es una alteración).
* Un SDDL sin ``D:`` (sin DACL) también es inválido.

``user_reachable``: escritores a los que pertenece una cuenta de usuario normal
(Todos, Usuarios autenticados, Usuarios, Interactivo, Red, Acceso por lotes, Usuarios del
dominio...). ``non_admin_writers``: cualquier escritor que no sea SYSTEM, Administradores,
el propietario creador, un SID de servicio (S-1-5-80-...) o un grupo administrativo de dominio.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Final

import pywintypes
import win32security

from tangie.collectors.channels import ChannelSpec

log = logging.getLogger("tangie.collectors.access")

_WRITE_MASK: Final = 0x2 | 0x40 | 0x10000000 | 0x40000000
_ACCESS_ALLOWED: Final = 0
_ACCESS_DENIED: Final = 1
_ACCESS_ALLOWED_OBJECT: Final = 5
_ACCESS_DENIED_OBJECT: Final = 6
MAX_SDDL_CHARS: Final = 16384
UNREADABLE_REASON: Final = "no se pudo interpretar el descriptor de seguridad del canal"
_EVERYONE: Final = "S-1-1-0"

_PRIVILEGED: Final = frozenset({"S-1-5-18", "S-1-5-32-544", "S-1-3-0"})
_ADMIN_RIDS: Final = frozenset({"500", "512", "517", "518", "519"})  # admin, DA, CA, SA, EA
_USER_GROUPS: Final = frozenset(
    {"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-2", "S-1-5-3"}
)
_USER_RIDS: Final = frozenset({"513", "514"})  # Usuarios y Invitados del dominio


@dataclass(frozen=True)
class SddlAccess:
    """Quién puede escribir según un SDDL."""

    non_admin_writers: tuple[str, ...]
    user_reachable: tuple[str, ...]
    valid: bool = True

    @property
    def user_writable(self) -> bool:
        return bool(self.user_reachable)


@dataclass(frozen=True)
class AccessCheck:
    """Resultado para un canal."""

    user_writable: bool
    non_admin_writers: tuple[str, ...]
    altered: bool  # escribible por no administradores en un canal que no debería serlo
    reason: str = ""


def _is_privileged(sid: str) -> bool:
    if sid in _PRIVILEGED or sid.startswith("S-1-5-80-"):
        return True
    return sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[-1] in _ADMIN_RIDS


def _is_user_group(sid: str) -> bool:
    if sid in _USER_GROUPS:
        return True
    return sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[-1] in _USER_RIDS


_INVALID: Final = SddlAccess((), (), valid=False)


def parse_sddl(sddl: str) -> SddlAccess:
    """Extrae los escritores sin privilegios de un SDDL con las API de seguridad de Windows."""
    if not isinstance(sddl, str) or not sddl or len(sddl) > MAX_SDDL_CHARS or "D:" not in sddl:
        return _INVALID
    if sddl.count("(") != sddl.count(")"):
        return _INVALID  # Windows tolera un ")" sobrante; aquí un descriptor así se rechaza (fallo seguro)
    try:
        descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, win32security.SDDL_REVISION_1
        )
        dacl = descriptor.GetSecurityDescriptorDacl()
    except (pywintypes.error, ValueError):
        return _INVALID
    if dacl is None:
        # DACL nula: el sistema concede acceso total a todos (incluida la escritura).
        return SddlAccess((_EVERYONE,), (_EVERYONE,))
    non_admin: list[str] = []
    reachable: list[str] = []
    try:
        count = dacl.GetAceCount()
        for index in range(count):
            ace = dacl.GetAce(index)
            ace_type = ace[0][0]
            if ace_type in (_ACCESS_DENIED, _ACCESS_DENIED_OBJECT):
                continue
            if ace_type not in (_ACCESS_ALLOWED, _ACCESS_ALLOWED_OBJECT):
                return _INVALID  # condicional / de devolución de llamada / desconocida
            if not ace[1] & _WRITE_MASK:
                continue
            sid = str(win32security.ConvertSidToStringSid(ace[-1]))
            if _is_privileged(sid):
                continue
            if sid not in non_admin:
                non_admin.append(sid)
            if _is_user_group(sid) and sid not in reachable:
                reachable.append(sid)
    except (pywintypes.error, NotImplementedError, TypeError, IndexError, ValueError):
        return _INVALID  # ACE que pywin32 no sabe leer: fallo seguro
    return SddlAccess(tuple(non_admin), tuple(reachable))


def evaluate(spec: ChannelSpec, sddl: str) -> AccessCheck:
    """Interpreta el SDDL de un canal según lo que se espera de él."""
    info = parse_sddl(sddl)
    if not info.valid:
        # Fallo seguro: sin poder leer el descriptor, en un canal que no debe ser escribible por
        # no administradores se trata como alterado; en los demás, degradado con motivo.
        return AccessCheck(False, (), not spec.user_writable_expected, UNREADABLE_REASON)
    altered = bool(info.non_admin_writers) and not spec.user_writable_expected
    reason = "permisos del canal alterados" if altered else ""
    return AccessCheck(info.user_writable, info.non_admin_writers, altered, reason)


def read_channel_sddl(evt: Any, channel: str) -> str:
    """SDDL del canal (``EvtChannelConfigAccess``). Lanza ``pywintypes.error``."""
    cfg = evt.EvtOpenChannelConfig(channel, None, 0)
    try:
        value = evt.EvtGetChannelConfigProperty(cfg, evt.EvtChannelConfigAccess)[0]
    finally:
        _close(cfg)
    return value if isinstance(value, str) else ""


def check_channel(evt: Any, spec: ChannelSpec) -> AccessCheck | None:
    """Lee y evalúa los permisos de un canal; ``None`` si no se pudo leer."""
    try:
        return evaluate(spec, read_channel_sddl(evt, spec.channel))
    except pywintypes.error:
        return None


def _close(handle: Any) -> None:
    closer = getattr(handle, "Close", None)
    if callable(closer):
        try:
            closer()
        except pywintypes.error:
            log.debug("No se pudo cerrar un identificador de configuración.", exc_info=True)
