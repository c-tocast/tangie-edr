"""Pruebas de tangie.common.config."""

import json
import os

import pytest

from tangie.common import acl
from tangie.common.config import (
    MAX_CONFIG_BYTES,
    ConfigError,
    TangieConfig,
    load_config,
    write_default_config,
)

_DEFAULT_JSON = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "tangie",
    "resources",
    "default_config.json",
)


def _cargar_texto(tmp_path, texto: str) -> TangieConfig:
    p = tmp_path / "config.json"
    p.write_text(texto, encoding="utf-8")
    return load_config(str(p), root=None, verify_security=False)


def _cargar_dict(tmp_path, d: dict) -> TangieConfig:
    return _cargar_texto(tmp_path, json.dumps(d))


def test_defaults_validos() -> None:
    cfg = TangieConfig()
    assert cfg.schema_version == 1 and cfg.retention.days == 30


def test_default_config_json_valido_estricto() -> None:
    with open(_DEFAULT_JSON, encoding="utf-8") as fh:
        texto = fh.read()
    cfg = TangieConfig.model_validate_json(texto, strict=True)
    assert cfg == TangieConfig()
    assert cfg.network.subnets == ()
    assert json.loads(texto) == TangieConfig().model_dump(mode="json")


def test_json_estricto_acepta_cadenas_de_red_y_enteros_como_float(tmp_path) -> None:
    cfg = _cargar_dict(
        tmp_path,
        {"network": {"subnets": ["10.1.0.0/22"]}, "storage": {"batch_timeout_seconds": 2}},
    )
    assert str(cfg.network.subnets[0]) == "10.1.0.0/22"
    assert cfg.storage.batch_timeout_seconds == 2.0


def test_archivo_ausente_devuelve_defaults(tmp_path) -> None:
    assert (
        load_config(str(tmp_path / "no.json"), root=None, verify_security=False)
        == TangieConfig()
    )


def test_json_invalido(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, "{no es json")


def test_clave_desconocida(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"desconocida": 1})


@pytest.mark.parametrize(
    "subred",
    [
        "8.8.8.0/24",
        "127.0.0.0/24",
        "192.168.0.0/16",
        "169.254.0.0/24",
        "192.168.1.5",  # sin prefijo explícito
        "192.168.1.5/24",  # bits de host
    ],
)
def test_subred_invalida(tmp_path, subred: str) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"network": {"subnets": [subred]}})


def test_subred_valida(tmp_path) -> None:
    cfg = _cargar_dict(tmp_path, {"network": {"subnets": ["10.1.0.0/22"]}})
    assert len(cfg.network.subnets) == 1


def test_subredes_solapadas_o_duplicadas(tmp_path) -> None:
    for lista in (
        ["192.168.1.0/24", "192.168.1.0/24"],
        ["192.168.0.0/22", "192.168.1.0/24"],
    ):
        with pytest.raises(ConfigError):
            _cargar_dict(tmp_path, {"network": {"subnets": lista}})


def test_total_de_direcciones_y_cantidad(tmp_path) -> None:
    # 5 x /22 (1024 c/u) = 5120 > 4096
    lista = [f"10.{i}.0.0/22" for i in range(5)]
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"network": {"subnets": lista}})
    # 17 subredes > max_length 16
    lista = [f"10.0.{i}.0/24" for i in range(17)]
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"network": {"subnets": lista}})


def test_intervalo_invalido(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"network": {"scan_interval_seconds": 1}})


def test_hash_invalido_normalizado_y_duplicados(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"sysmon": {"allowed_sha256": ["abc"]}})
    cfg = _cargar_dict(tmp_path, {"sysmon": {"allowed_sha256": ["ab" * 32]}})
    assert cfg.sysmon.allowed_sha256 == ("AB" * 32,)
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"sysmon": {"allowed_sha256": ["ab" * 32, "AB" * 32]}})


def test_demasiados_hashes(tmp_path) -> None:
    hashes = [f"{i:064x}" for i in range(65)]
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"sysmon": {"allowed_sha256": hashes}})


def test_estricto_rechaza_tipos_coaccionados(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"retention": {"days": "30"}})
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"network": {"enabled": 1}})


def test_nan_e_infinito(tmp_path) -> None:
    for valor in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ConfigError):
            _cargar_texto(tmp_path, '{"storage": {"batch_timeout_seconds": %s}}' % valor)


def test_anidamiento_excesivo(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, "[" * 100_000 + "]" * 100_000)


def test_utf8_invalido(tmp_path) -> None:
    p = tmp_path / "config.json"
    p.write_bytes(b'{"schema_version": 1, "x": "\xff\xfe"}')
    with pytest.raises(ConfigError):
        load_config(str(p), root=None, verify_security=False)


def test_archivo_demasiado_grande(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, "{}" + " " * (MAX_CONFIG_BYTES + 1))


def test_ruta_ilegible_es_error(tmp_path) -> None:
    # Un directorio donde se espera un archivo no debe volver a los valores por defecto.
    d = tmp_path / "config.json"
    d.mkdir()
    with pytest.raises(ConfigError):
        load_config(str(d), root=None, verify_security=False)


def test_verify_security_envuelve_error(tmp_path) -> None:
    p = tmp_path / "config.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(str(p), root=str(tmp_path))


def test_verify_security_requiere_root(tmp_path) -> None:
    p = tmp_path / "config.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(str(p), root=None)


def test_verify_security_lee_por_handle_verificado(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    p = tmp_path / "config.json"
    p.write_text('{"retention": {"days": 7}}', encoding="utf-8")
    cfg = load_config(str(p), root=str(tmp_path))
    assert cfg.retention.days == 7


def test_write_default_config_roundtrip(tmp_path) -> None:
    p = tmp_path / "config.json"
    write_default_config(str(p), verify_security=False)
    assert load_config(str(p), root=None, verify_security=False) == TangieConfig()
    assert [f.name for f in tmp_path.iterdir()] == ["config.json"]


def test_write_default_config_no_crea_directorios(tmp_path) -> None:
    with pytest.raises(ConfigError):
        write_default_config(str(tmp_path / "sub" / "config.json"), verify_security=False)
    assert not (tmp_path / "sub").exists()


def test_write_default_config_exige_directorio_seguro(tmp_path) -> None:
    with pytest.raises(ConfigError):
        write_default_config(str(tmp_path / "config.json"), root=str(tmp_path))
    with pytest.raises(ConfigError):
        write_default_config(str(tmp_path / "config.json"))  # sin root
    assert not (tmp_path / "config.json").exists()


def test_claves_duplicadas(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, '{"retention": {"days": 5, "days": 6}}')
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, '{"retention": {"days": 5}, "retention": {"days": 6}}')


@pytest.mark.parametrize("valor", ["true", "1.0", "2", '"1"'])
def test_schema_version_estricto(tmp_path, valor: str) -> None:
    with pytest.raises(ConfigError):
        _cargar_texto(tmp_path, '{"schema_version": %s}' % valor)
    assert _cargar_texto(tmp_path, '{"schema_version": 1}').schema_version == 1


def test_write_default_config_envuelve_oserror(tmp_path, monkeypatch) -> None:
    def falla(src, dst):
        raise PermissionError("denegado")

    monkeypatch.setattr(os, "replace", falla)
    with pytest.raises(ConfigError):
        write_default_config(str(tmp_path / "config.json"), verify_security=False)
    assert list(tmp_path.iterdir()) == []  # el temporal se limpia


def test_write_default_config_rechaza_programdata() -> None:
    from tangie.common.winpaths import program_data_dir

    destino = os.path.join(program_data_dir(), "config.json")
    with pytest.raises(acl.InsecurePathError):
        write_default_config(destino, root=program_data_dir())
    assert not os.path.exists(destino)


# --- H1a: nuevos campos y secciones -------------------------------------------
_LIMITES = [
    ("retention", "days", 1, 3650),
    ("retention", "info_days", 1, 3650),
    ("retention", "alerts_days", 1, 3650),
    ("network", "probe_rate_per_second", 1, 20),
    ("network", "scan_interval_seconds", 60, 86400),
    ("storage", "queue_size", 100, 200000),
    ("storage", "max_db_mb", 50, 10240),
    ("storage", "retention_interval_minutes", 5, 1440),
    ("service", "shutdown_timeout_seconds", 5, 120),
    ("service", "watchdog_stall_seconds", 30, 3600),
    ("collectors", "persistence_interval_seconds", 60, 86400),
    ("collectors", "tamper_interval_seconds", 5, 3600),
    ("detection", "alert_dedup_window_seconds", 0, 86400),
    ("detection", "max_correlation_keys", 100, 100000),
    ("ipc", "max_instances", 1, 16),
    ("ipc", "max_request_bytes", 1024, 1048576),
    ("ipc", "max_response_bytes", 4096, 8388608),
    ("ipc", "read_timeout_seconds", 1, 60),
    ("ipc", "idle_timeout_seconds", 5, 600),
]
_COLECTORES = (
    "sysmon", "security", "system", "defender", "powershell", "arp", "persistence", "tamper",
)


def _con(seccion: str, campo: str, valor) -> dict:
    return {seccion: {campo: valor}}


def test_nuevos_valores_por_defecto() -> None:
    c = TangieConfig()
    assert (c.retention.days, c.retention.info_days, c.retention.alerts_days) == (30, 7, 365)
    assert c.network.subnets == () and c.network.auto_discover is True
    assert c.network.active_probe is True and c.network.probe_rate_per_second == 20
    assert c.network.resolve_hostnames is True and c.network.scan_interval_seconds == 300
    assert c.sysmon.check_revocation is False and c.sysmon.allowed_sha256 == ()
    assert (c.storage.queue_size, c.storage.max_db_mb) == (10000, 2048)
    assert c.storage.retention_interval_minutes == 360
    assert c.service.log_level == "INFO" and c.service.shutdown_timeout_seconds == 20
    assert c.service.watchdog_stall_seconds == 120
    assert all(getattr(c.collectors, n) is True for n in _COLECTORES)
    assert c.collectors.persistence_interval_seconds == 300
    assert c.collectors.tamper_interval_seconds == 30
    assert c.detection.enabled and c.detection.disabled_rule_ids == ()
    assert c.detection.alert_dedup_window_seconds == 300
    assert c.detection.max_correlation_keys == 10000
    assert (c.ipc.max_instances, c.ipc.max_request_bytes) == (4, 65536)
    assert (c.ipc.max_response_bytes, c.ipc.read_timeout_seconds) == (1048576, 10)
    assert c.ipc.idle_timeout_seconds == 60 and c.schema_version == 1


@pytest.mark.parametrize("seccion,campo,minimo,maximo", _LIMITES)
def test_limites_de_enteros(tmp_path, seccion, campo, minimo, maximo) -> None:
    extra = {}
    if (seccion, campo) == ("retention", "info_days"):
        extra = {"days": 3650}
    elif (seccion, campo) == ("retention", "days"):
        extra = {"info_days": 1}
    for valor in (minimo, maximo):
        cfg = _cargar_dict(tmp_path, {seccion: {**extra, campo: valor}})
        assert getattr(getattr(cfg, seccion), campo) == valor
    for valor in (minimo - 1, maximo + 1):
        with pytest.raises(ConfigError):
            _cargar_dict(tmp_path, _con(seccion, campo, valor))


@pytest.mark.parametrize("seccion,campo,minimo,maximo", _LIMITES)
def test_enteros_estrictos(tmp_path, seccion, campo, minimo, maximo) -> None:
    for malo in (True, str(minimo), float(minimo) + 0.5):
        with pytest.raises(ConfigError):
            _cargar_dict(tmp_path, _con(seccion, campo, malo))


@pytest.mark.parametrize(
    "seccion",
    ["retention", "network", "sysmon", "storage", "service", "collectors", "detection", "ipc"],
)
def test_claves_extra_rechazadas_por_seccion(tmp_path, seccion) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {seccion: {"desconocida": 1}})


@pytest.mark.parametrize(
    "seccion,campo",
    [
        ("network", "auto_discover"),
        ("network", "active_probe"),
        ("network", "resolve_hostnames"),
        ("sysmon", "check_revocation"),
        ("detection", "enabled"),
        *[("collectors", n) for n in _COLECTORES],
    ],
)
def test_booleanos_estrictos(tmp_path, seccion, campo) -> None:
    cfg = _cargar_dict(tmp_path, _con(seccion, campo, False))
    assert getattr(getattr(cfg, seccion), campo) is False
    for malo in (1, "true", "yes", None):
        with pytest.raises(ConfigError):
            _cargar_dict(tmp_path, _con(seccion, campo, malo))


def test_info_days_no_mayor_que_days(tmp_path) -> None:
    cfg = _cargar_dict(tmp_path, {"retention": {"days": 10, "info_days": 10}})
    assert cfg.retention.info_days == 10
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"retention": {"days": 10, "info_days": 11}})
    with pytest.raises(ConfigError):  # info_days por defecto (7) mayor que days
        _cargar_dict(tmp_path, {"retention": {"days": 5}})


def test_log_level_literal(tmp_path) -> None:
    for nivel in ("DEBUG", "INFO", "WARNING", "ERROR"):
        cfg = _cargar_dict(tmp_path, {"service": {"log_level": nivel}})
        assert cfg.service.log_level == nivel
    for malo in ("info", "CRITICAL", "", 20, None):
        with pytest.raises(ConfigError):
            _cargar_dict(tmp_path, {"service": {"log_level": malo}})


def test_disabled_rule_ids_tupla_desde_json(tmp_path) -> None:
    cfg = _cargar_dict(
        tmp_path, {"detection": {"disabled_rule_ids": ["TG-AB-001", "TG-ABCD-999"]}}
    )
    assert cfg.detection.disabled_rule_ids == ("TG-AB-001", "TG-ABCD-999")
    assert isinstance(cfg.detection.disabled_rule_ids, tuple)


@pytest.mark.parametrize(
    "malo",
    [
        "tg-ab-001", "TG-A-001", "TG-ABCDE-001", "TG-AB-01", "TG-AB-0001", "TG-AB-00a",
        "XX-AB-001", "TG-AB-001 ", "TG-AB-001" + chr(10), "TG-A1-001", "",
    ],
)
def test_disabled_rule_ids_formato_invalido(tmp_path, malo) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": [malo]}})


def test_disabled_rule_ids_duplicados_y_maximo(tmp_path) -> None:
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": ["TG-AB-001", "TG-AB-001"]}})
    ids = [f"TG-AB-{i:03d}" for i in range(256)]
    cfg = _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": ids}})
    assert len(cfg.detection.disabled_rule_ids) == 256
    ids.append("TG-ABC-000")
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": ids}})
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": "TG-AB-001"}})
    with pytest.raises(ConfigError):
        _cargar_dict(tmp_path, {"detection": {"disabled_rule_ids": [1]}})


def test_subnets_vacio_y_modelo_congelado(tmp_path) -> None:
    assert _cargar_dict(tmp_path, {"network": {"subnets": []}}).network.subnets == ()
    with pytest.raises(Exception):
        TangieConfig().ipc.max_instances = 5  # type: ignore[misc]


def test_default_config_json_es_el_volcado_exacto() -> None:
    with open(_DEFAULT_JSON, encoding="utf-8") as fh:
        texto = fh.read()
    assert TangieConfig.model_validate_json(texto) == TangieConfig()
    assert json.loads(texto) == TangieConfig().model_dump(mode="json")


def test_sin_firma_microsoft_exige_hash(tmp_path) -> None:
    h = "ab" * 32
    with pytest.raises(ConfigError, match="al menos un hash"):
        _cargar_dict(tmp_path, {"sysmon": {"require_microsoft_signature": False}})
    cfg = _cargar_dict(
        tmp_path, {"sysmon": {"require_microsoft_signature": False, "allowed_sha256": [h]}}
    )
    assert cfg.sysmon.require_microsoft_signature is False
    assert cfg.sysmon.allowed_sha256 == (h.upper(),)
    assert _cargar_dict(tmp_path, {"sysmon": {"allowed_sha256": []}}).sysmon.allowed_sha256 == ()


def test_read_limited_secure_solo_por_nombre(tmp_path) -> None:
    from tangie.common import config as cfgmod

    p = tmp_path / "c.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(TypeError):
        cfgmod._read_limited(str(p), None, False)  # type: ignore[misc]
    assert cfgmod._read_limited(str(p), None, secure=False) == b"{}"
