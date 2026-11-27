"""Prueba de tiempo de expresiones regulares: HERRAMIENTA DE DESARROLLO Y PRUEBAS.

NO la importan el motor ni el cargador (ver ``tests/test_detection_regex_manifest.py``).
Se usa desde ``tools/approve_regexes.py`` y desde las pruebas para aprobar los
patrones de las reglas antes de incluirlos en ``regex_manifest.json``.

Cada patrón se prueba contra entradas adversarias (cadenas repetidas de hasta
64 KiB y mezclas hechas con sus literales), en tamaños crecientes, tomando el
MÍNIMO de 3 repeticiones por tamaño. Si un tamaño menor ya anticipa
(extrapolación cúbica) un coste excesivo, se rechaza sin ejecutar el mayor.
Cada coincidencia debe tardar menos que el presupuesto del motor (20 ms).
La prueba corre en un proceso hijo (``multiprocessing`` con ``spawn``) con un
límite duro de 3 s por patrón; si se supera, el hijo se termina y el patrón se
rechaza. ``spawn`` reimporta el módulo principal: los programas que lo usen
deben protegerse con ``if __name__ == "__main__"``.

Es una heurística: no demuestra ausencia de ReDoS.
"""

from __future__ import annotations

import multiprocessing
import re
import time
from typing import Any, Callable, Final, Sequence

from tangie.detection.regexlint import RegexLintError, lint_pattern

ADVERSARIAL_LEN: Final = 65536
MATCH_BUDGET_S: Final = 0.020  # = presupuesto de CPU por regla del motor
PROBE_TIMEOUT_S: Final = 3.0
PROBE_STARTUP_S: Final = 20.0  # margen para arrancar el hijo (solo el primer resultado)
REPETITIONS: Final = 3
_PREDICT_LIMIT_S: Final = 0.5
_SIZES: Final = (128, 512, 2048, 8192, 32768, ADVERSARIAL_LEN)


def _adversarial_inputs(literals: frozenset[str], size: int) -> list[str]:
    base = "".join(sorted(literals))[:64]
    inputs = [
        "a" * size,
        "a" * (size - 1) + "!",
        "\\" * size,
        "-" * size,
        " " * size,
        "a" * (size - 1) + "\n",
    ]
    if base:
        inputs.append((base * (size // len(base) + 1))[:size])
        inputs.append(((base * (size // len(base) + 1))[: size - 1]) + "!")
        for ch in sorted(literals)[:8]:
            inputs.append(ch * size)
    return inputs


def check_timing(compiled: re.Pattern[str], literals: frozenset[str]) -> None:
    """Prueba de tiempo en este proceso; lanza ``RegexLintError`` si alguna coincidencia es lenta."""
    for text_index in range(len(_adversarial_inputs(literals, 8))):
        previous: tuple[int, float] | None = None
        for size in _SIZES:
            text = _adversarial_inputs(literals, size)[text_index]
            if previous is not None:
                ratio = size / previous[0]
                if previous[1] * ratio**3 > _PREDICT_LIMIT_S:
                    raise RegexLintError("La expresión crece de forma no lineal (posible ReDoS).")
            best = float("inf")
            for _ in range(REPETITIONS):
                start = time.perf_counter()
                compiled.search(text)
                best = min(best, time.perf_counter() - start)
            if best > MATCH_BUDGET_S:
                raise RegexLintError("La expresión es demasiado lenta con entradas adversarias.")
            previous = (size, best)


def _probe_one(pattern: str, cased: bool) -> str | None:
    try:
        literals = lint_pattern(pattern)
        compiled = re.compile(pattern, 0 if cased else re.IGNORECASE)
        check_timing(compiled, literals)
    except RegexLintError as exc:
        return str(exc)
    except (re.error, RecursionError):
        return "Expresión regular no válida."
    return None


def _probe_worker(conn: Any, items: Sequence[tuple[str, bool]]) -> None:
    """Proceso hijo: prueba cada patrón y envía ``(índice, error | None)``."""
    try:
        for index, (pattern, cased) in enumerate(items):
            conn.send((index, _probe_one(pattern, cased)))
    finally:
        conn.close()


def _hang_worker(conn: Any, items: Sequence[tuple[str, bool]]) -> None:
    """Hijo que nunca responde (solo para probar el tiempo límite)."""
    try:
        time.sleep(600)
    finally:
        conn.close()


def probe_many(
    items: Sequence[tuple[str, bool]],
    *,
    timeout: float = PROBE_TIMEOUT_S,
    startup: float = PROBE_STARTUP_S,
    _worker: Callable[[Any, Sequence[tuple[str, bool]]], None] = _probe_worker,
) -> dict[tuple[str, bool], str | None]:
    """Prueba por lotes en un hijo ``spawn`` con límite duro por patrón.

    Devuelve ``{(patrón, cased): None | motivo}``.
    """
    pending = list(dict.fromkeys(items))
    results: dict[tuple[str, bool], str | None] = {}
    ctx = multiprocessing.get_context("spawn")
    while pending:
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_worker, args=(child, pending), daemon=True)
        proc.start()
        child.close()
        done = 0
        failure: str | None = None
        try:
            while done < len(pending):
                wait = timeout + (startup if done == 0 else 0.0)
                if not parent.poll(wait):
                    failure = "La prueba de tiempo superó el límite duro."
                    break
                try:
                    index, message = parent.recv()
                except (EOFError, OSError):
                    failure = "La prueba de tiempo terminó de forma inesperada."
                    break
                results[pending[index]] = message
                done = index + 1
        finally:
            if proc.is_alive():
                proc.terminate()
            proc.join(5)
            if proc.is_alive():
                proc.kill()
                proc.join(5)
            proc.close()
            parent.close()
        if failure is None:
            break
        results[pending[done]] = failure
        pending = pending[done + 1 :]
    return results
