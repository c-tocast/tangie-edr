"""Herramienta de desarrollo: aprueba las expresiones regulares de las reglas.

Uso (desde la raíz del repositorio, con el entorno virtual)::

    .venv\\Scripts\\python.exe tools\\approve_regexes.py

1. Lee las reglas de ``tangie/resources/rules/*.yml`` (sin ACL: es código fuente).
2. Pasa cada patrón por la prueba de tiempo de ``tangie.detection.regexprobe``
   (proceso hijo ``spawn`` con límite duro; mínimo de 3 repeticiones por tamaño,
   hasta 64 KiB, <= 20 ms por coincidencia), con ``{systemdrive}`` ya sustituido.
3. Si todos pasan, reescribe ``regex_manifest.json``: lista ordenada de SHA-256 de
   ``patrón + "\\x00" + banderas`` (forma del archivo de reglas, independiente de
   la máquina). Si alguno falla, no escribe nada y devuelve 1.

El servicio NUNCA ejecuta esto: en ejecución solo comprueba que cada patrón
figure en el manifiesto.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "tangie" / "resources" / "rules"


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from tangie.detection import loader, regexprobe
    from tangie.detection.regexlint import pattern_digest

    rules = []
    for path in sorted(RULES_DIR.glob("*.yml")):
        rejected: list[loader.RejectedRule] = []
        rules.extend(loader.parse_rules_text(path.read_bytes(), path.name, rejected))
        if rejected:
            for item in rejected:
                print(f"RECHAZADA {item.file}: {item.reason}")
            return 1

    raw: list[tuple[str, bool]] = []
    compiled_form: list[tuple[str, bool]] = []
    for rule in rules:
        raw.extend(loader.regex_patterns(rule, substitute=False))
        compiled_form.extend(loader.regex_patterns(rule, substitute=True))

    results = regexprobe.probe_many(compiled_form)
    failed = [(p, msg) for (p, _), msg in results.items() if msg is not None]
    for pattern, message in failed:
        print(f"PATRON RECHAZADO ({message}): {pattern}")
    if failed:
        return 1

    digests = sorted({pattern_digest(pattern, cased) for pattern, cased in raw})
    target = RULES_DIR / loader.MANIFEST_NAME
    target.write_text(json.dumps(digests, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(digests)} patrones aprobados en {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
