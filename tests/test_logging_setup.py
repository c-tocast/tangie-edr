"""Pruebas de tangie.common.logging_setup."""

import logging

import pytest

from tangie.common import acl
from tangie.common.logging_setup import configure_logging
from tangie.common.winpaths import program_data_dir


@pytest.fixture
def limpiar_logger():
    nombre = "tangie_test_logger"
    yield nombre
    logger = logging.getLogger(nombre)
    for h in list(logger.handlers):
        h.close()
        logger.removeHandler(h)


def test_no_crea_directorios(tmp_path, limpiar_logger) -> None:
    with pytest.raises(acl.InsecurePathError):
        configure_logging(str(tmp_path / "logs"), limpiar_logger, verify_security=False)
    assert not (tmp_path / "logs").exists()


def test_exige_directorio_seguro(tmp_path, limpiar_logger) -> None:
    with pytest.raises(acl.InsecurePathError):
        configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    with pytest.raises(acl.InsecurePathError):
        configure_logging(str(tmp_path), limpiar_logger)  # sin root


def test_rechaza_programdata_como_destino(limpiar_logger) -> None:
    pd = program_data_dir()
    with pytest.raises(acl.InsecurePathError):
        configure_logging(pd, limpiar_logger, root=pd)


def test_idempotente_y_escapa_caracteres(tmp_path, limpiar_logger, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    logger = configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    assert len(logger.handlers) == 1
    logger.info("linea1\nFALSA\r x y‮z\\n\x1b[31m ok")
    for h in logger.handlers:
        h.flush()
    contenido = (tmp_path / f"{limpiar_logger}.log").read_text(encoding="utf-8")
    assert len(contenido.splitlines()) == 1
    esperado = "linea1\\u000aFALSA\\u000d\\u2028x\\u2029y\\u202ez\\\\n\\u001b[31m ok"
    assert esperado in contenido
    assert contenido[:4].isdigit() and "Z " in contenido


_BS = chr(92)  # barra invertida


def _leer_log(logger, tmp_path, nombre) -> str:
    for h in logger.handlers:
        h.flush()
    return (tmp_path / f"{nombre}.log").read_text(encoding="utf-8")


def test_sustitutos_aislados_no_lanzan(tmp_path, limpiar_logger, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    logger = configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    logger.info(chr(0xDC80))
    logger.info(chr(0xD800) + "x")
    contenido = _leer_log(logger, tmp_path, limpiar_logger)
    assert len(contenido.splitlines()) == 2
    assert _BS + "udc80" in contenido and _BS + "ud800x" in contenido


def test_escapa_uso_privado_y_no_asignado(tmp_path, limpiar_logger, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    logger = configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    logger.info("a" + chr(0xE000) + "b" + chr(0x378) + "c" + chr(0xF0000) + "d")
    contenido = _leer_log(logger, tmp_path, limpiar_logger)
    esperado = "a" + _BS + "ue000b" + _BS + "u0378c" + _BS + "U000f0000d"
    assert esperado in contenido
    assert chr(0xE000) not in contenido and chr(0x378) not in contenido


def test_manejador_usa_backslashreplace(tmp_path, limpiar_logger, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    logger = configure_logging(str(tmp_path), limpiar_logger, root=str(tmp_path))
    assert logger.handlers[0].errors == "backslashreplace"
