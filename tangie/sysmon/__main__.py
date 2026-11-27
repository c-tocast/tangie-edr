"""CLI de administración de Sysmon: ``python -I tools\\sysmon_cli.py status|apply``.

(``python -I -m tangie.sysmon`` NO funciona: el modo aislado no incluye el repositorio en
``sys.path``; ``tools\\sysmon_cli.py`` lo añade y llama a ``main``.)

* ``status``: solo lectura. Muestra la instalación, la verificación del binario, la huella
  de la configuración activa, la línea base y el SHA-256 del XML empaquetado.
* ``apply``: requiere un terminal ELEVADO. Aplica ``tangie-sysmon.xml`` (ver ``apply.py``).
  Lo ejecuta el usuario o el instalador (H4); el servicio de Tangie nunca lo hace. En desarrollo
  hay que pasar ``--dev-source --expect-sha256 <hash del XML revisado>`` y se recomienda
  ``python -I tools\\sysmon_cli.py apply ...``.

Códigos de salida: 0 correcto, 1 fallo de la operación, 2 uso o configuración no válidos.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from typing import Sequence

from tangie.common import winpaths
from tangie.common.config import ConfigError, TangieConfig, load_config
from tangie.common.paths import TangiePaths, get_paths
from tangie.sysmon import CONFIG_RESOURCE_NAME, SYSMON_SCHEMA_VERSION
from tangie.sysmon.apply import DEV_WARNING, EULA_NOTICE, ApplyError, apply_config, pin_snippet, safe_text
from tangie.sysmon.configstate import (
    BaselineError,
    ConfigStateError,
    evaluate,
    read_baseline,
    read_rules_fingerprint,
)
from tangie.sysmon.locate import LocateError, locate_sysmon
from tangie.sysmon.verify import format_version, verify_sysmon


def _out(text: str) -> None:
    print(safe_text(text, 4000))


def _load(paths: TangiePaths) -> TangieConfig:
    return load_config(paths.config_path, root=winpaths.program_data_dir())


def _packaged_xml_sha(paths: TangiePaths) -> str | None:
    path = os.path.join(paths.resources_dir, "sysmon", CONFIG_RESOURCE_NAME)
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read(2 * 1024 * 1024)).hexdigest().upper()
    except OSError:
        return None


def cmd_status(paths: TangiePaths, config: TangieConfig) -> int:
    """Informe de solo lectura. Devuelve 0 si Sysmon es de confianza y no hay deriva."""
    ok = True
    sha = _packaged_xml_sha(paths)
    _out(f"Configuración empaquetada ({CONFIG_RESOURCE_NAME}, esquema {SYSMON_SCHEMA_VERSION}): "
         f"SHA-256 {sha or 'no disponible'}")
    try:
        install = locate_sysmon()
    except LocateError as exc:
        _out(f"No se pudo consultar Sysmon: {exc}")
        return 1
    if install is None:
        _out("Sysmon no está instalado.")
        return 1
    _out(f"Sysmon: servicio {install.service_name} ({install.service_state}), "
         f"controlador {install.driver_state or 'ausente'}")
    _out(f"Binario: {install.binary_path}")
    verdict = verify_sysmon(install, config.sysmon)
    _out(f"Verificación: {'DE CONFIANZA' if verdict.trusted else 'NO DE CONFIANZA'}; "
         f"versión {format_version(verdict.version)}; SHA-256 {verdict.sha256 or 'n/d'}; "
         f"firmante {verdict.signer or 'n/d'}")
    if install.driver_path is not None:
        _out(f"Controlador: {install.driver_path}; SHA-256 {verdict.driver_sha256 or 'n/d'}; "
             f"firmante {verdict.driver_signer or 'n/d'}")
    for reason in verdict.reasons:
        _out(f"  - motivo: {reason}")
    for warning in verdict.warnings:
        _out(f"  - advertencia: {warning}")
    snippet = pin_snippet(verdict.sha256) if verdict.trusted else None
    if snippet and not config.sysmon.allowed_sha256:
        _out("Para fijar este binario añada a la configuración (no se edita nada automáticamente):")
        _out(f"  {snippet}")
    ok = ok and verdict.trusted
    try:
        fingerprint = read_rules_fingerprint()
    except ConfigStateError as exc:
        _out(f"Huella de la configuración activa: no disponible ({exc}). ¿Terminal sin elevar?")
        fingerprint = None
        ok = False
    else:
        _out(f"Huella de la configuración activa: {fingerprint or 'valor Rules ausente'}")
    try:
        baseline = read_baseline(paths.data_dir, winpaths.program_data_dir())
    except BaselineError as exc:
        _out(f"Línea base: inválida o insegura ({exc})")
        return 1
    if baseline is None:
        _out("Línea base: sin línea base (se crea con 'apply').")
    else:
        status = evaluate(fingerprint, baseline)
        _out(f"Línea base: huella {baseline.fingerprint}, XML {baseline.config_sha256}, "
             f"aplicada {baseline.applied_utc}")
        label = {"match": "coincide con la línea base", "drift": "DERIVA respecto a la línea base"}
        _out(f"Estado de la configuración: {label.get(status.state, status.state)}")
        ok = ok and status.state == "match"
    return 0 if ok else 1


def cmd_apply(paths: TangiePaths, config: TangieConfig, args: argparse.Namespace) -> int:
    # Los avisos van a stderr para no mezclarse con el resultado de la operación.
    if args.dev_source:
        print(safe_text(DEV_WARNING, 1000), file=sys.stderr)
    print(safe_text(EULA_NOTICE, 1000), file=sys.stderr)
    try:
        result = apply_config(
            paths=paths, config=config, dev_source=args.dev_source, expect_sha256=args.expect_sha256
        )
    except ApplyError as exc:
        _out(f"ERROR: {exc}")
        return 1
    _out(f"Configuración aplicada desde {result.xml_path}")
    _out(f"SHA-256 del XML: {result.config_sha256}")
    _out(f"SHA-256 verificado de Sysmon: {result.sysmon_sha256 or 'n/d'}")
    _out(f"Huella de la configuración activa: {result.fingerprint}")
    _out(f"Línea base escrita en {result.baseline_path}")
    snippet = result.pin_snippet()
    if snippet and not config.sysmon.allowed_sha256:
        _out("Para fijar este binario añada a la configuración (no se edita nada automáticamente):")
        _out(f"  {snippet}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -I tools\\sysmon_cli.py",
        description="Administración de Sysmon para Tangie-EDR (el servicio nunca ejecuta 'apply').",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Muestra el estado (solo lectura).")
    ap = sub.add_parser("apply", help="Aplica la configuración (requiere terminal elevado).")
    ap.add_argument(
        "--dev-source",
        action="store_true",
        help="Modo desarrollo: usa el XML del repositorio (copiándolo antes a un directorio seguro).",
    )
    ap.add_argument(
        "--expect-sha256",
        metavar="HASH",
        help="SHA-256 del XML revisado; se aborta si no coincide (obligatorio en modo desarrollo).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        paths = get_paths()
        config = _load(paths)
    except (ConfigError, OSError) as exc:
        _out(f"ERROR de configuración: {exc}")
        return 2
    if args.command == "status":
        return cmd_status(paths, config)
    return cmd_apply(paths, config, args)


if __name__ == "__main__":
    sys.exit(main())
