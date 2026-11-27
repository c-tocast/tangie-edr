"""Garantiza que el código de producción nunca desactiva la verificación de seguridad."""

import ast
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE = _ROOT / "tangie"
_FLAG = "verify_security"
_FLAGS = frozenset({_FLAG, "secure"})  # "secure" es el parámetro interno de config._read_limited


def _production_files() -> list[Path]:
    return sorted(
        p for p in _PACKAGE.rglob("*.py") if "tests" not in p.relative_to(_ROOT).parts
    )


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _ok_value(flag: str, node: ast.AST | None) -> bool:
    """``verify_security``: solo True. ``secure``: True o el nombre ``verify_security``."""
    if _is_true(node):
        return True
    return flag == "secure" and isinstance(node, ast.Name) and node.id == _FLAG


def _mentions_flag(node: ast.AST) -> bool:
    """El nodo contiene alguna bandera (p. ej. ``**{"verify_security": 0}``)."""
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and n.value in _FLAGS:
            return True
        if isinstance(n, ast.Name) and n.id in _FLAGS:
            return True
        if isinstance(n, ast.keyword) and n.arg in _FLAGS:
            return True
    return False


def _violations(source: str, filename: str) -> list[str]:
    """Usos de ``verify_security`` distintos del literal ``True``."""
    out: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in _FLAGS and not _ok_value(kw.arg, kw.value):
                    out.append(f"{filename}:{kw.value.lineno}: {kw.arg} no es el literal True")
                elif kw.arg is None and _mentions_flag(kw.value):
                    out.append(f"{filename}:{kw.value.lineno}: **kwargs menciona {_FLAG}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            pos = args.posonlyargs + args.args
            defaults = [None] * (len(pos) - len(args.defaults)) + list(args.defaults)
            pares = list(zip(pos, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
            for arg, default in pares:
                if arg.arg in _FLAGS and default is not None and not _ok_value(arg.arg, default):
                    out.append(
                        f"{filename}:{arg.lineno}: el valor por defecto de {arg.arg} no es True"
                    )
    return out


def test_hay_archivos_de_produccion() -> None:
    assert len(_production_files()) > 5


def test_produccion_no_desactiva_verify_security() -> None:
    problemas: list[str] = []
    for path in _production_files():
        problemas += _violations(path.read_text(encoding="utf-8"), str(path.relative_to(_ROOT)))
    assert not problemas, "\n".join(problemas)


@pytest.mark.parametrize(
    "codigo,cantidad",
    [
        ("f(verify_security=False)", 1),
        ("f(verify_security=flag)", 1),
        ("f(a, verify_security=not x)", 1),
        ("f(verify_security=True)", 0),
        ("f(a, b)", 0),
        ("o.m(1, verify_security=None)", 1),
        ("f(**{'verify_security': False})", 1),
        ("f(**dict(verify_security=0))", 2),
        ("f(**opts)", 0),
        ("f(**{'otra': 1})", 0),
        ("def f(a, verify_security=False): pass", 1),
        ("def f(a, verify_security=None): pass", 1),
        ("def f(a, verify_security=True): pass", 0),
        ("def f(a, *, verify_security=False): pass", 1),
        ("def f(a, *, verify_security=True): pass", 0),
        ("def f(a, *, verify_security: bool): pass", 0),
        ("def f(verify_security=x, b=1): pass", 1),
        ("async def f(verify_security=0): pass", 1),
        ("g = lambda verify_security=False: 1", 1),
        ("def f(otro=False): pass", 0),
        ("_read_limited(p, r, secure=False)", 1),
        ("_read_limited(p, r, secure=verify_security)", 0),
        ("_read_limited(p, r, secure=True)", 0),
        ("_read_limited(p, r, secure=otra)", 1),
        ("_read_limited(p, r, secure=not verify_security)", 1),
        ("def g(p, *, secure=False): pass", 1),
        ("def g(p, secure=None): pass", 1),
        ("def g(p, *, secure=True): pass", 0),
        ("def g(p, *, secure: bool): pass", 0),
        ("f(**{'secure': False})", 1),
        ("g(verify_security=verify_security)", 1),
    ],
)
def test_detector_detecta_patrones_inseguros(codigo: str, cantidad: int) -> None:
    assert len(_violations(codigo, "x.py")) == cantidad
