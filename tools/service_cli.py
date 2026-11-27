"""Lanzador de la CLI del servicio que funciona con ``python -I`` (modo aislado).

``python -I`` no pone ni el directorio actual ni el del script en ``sys.path`` y el paquete
``tangie`` no está instalado en el entorno virtual; por eso este script añade la raíz del
repositorio al principio de ``sys.path`` y llama a ``tangie.service.__main__.main``.

Uso::

    .venv\\Scripts\\python.exe -I tools\\service_cli.py status
    .venv\\Scripts\\python.exe -I tools\\service_cli.py debug      (terminal ELEVADO; Ctrl+C para detener)
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    if str(REPO_ROOT) != sys.path[0]:
        sys.path.insert(0, str(REPO_ROOT))
    from tangie.service.__main__ import main as cli_main

    return cli_main(sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    sys.exit(main())
