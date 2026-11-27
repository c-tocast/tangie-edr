"""Unión de fragmentos de bloques de script de PowerShell (evento 4104).

Un script largo se parte en varios eventos con el mismo ``ScriptBlockId`` y un
``MessageNumber`` creciente; un marcador de ataque puede quedar dividido entre dos
fragmentos. Por cada fragmento se calcula ``ScriptBlockJoined`` = los últimos 512
caracteres del fragmento anterior del mismo bloque + el texto de este fragmento, de modo
que una regla que busque en ``ScriptBlockJoined`` vea el marcador completo.

El contenido lo controla el atacante (incluso puede escribir eventos 4104 falsos en el
canal), así que el estado está acotado y todo límite se cuenta, nunca se ignora:

* como máximo ``MAX_BLOCKS`` (256) bloques abiertos; al llegar al límite se expulsa el
  menos reciente (``evictions``);
* TTL de 10 minutos desde el último fragmento (``expired``);
* ``MessageTotal`` ≤ 100 y coherente con ``MessageNumber`` (si no, ``rejected``);
* ≤ 1 MiB de texto por bloque (si se supera, el bloque deja de unirse: ``oversize``).

En todos los casos de "no se puede unir" el campo contiene solo el texto del fragmento,
de modo que las reglas siguen viéndolo. Solo se guarda la cola de 512 caracteres por
bloque (el límite de 1 MiB es un contador, no un búfer).

Limitaciones: se une cada fragmento con el inmediatamente anterior (``MessageNumber - 1``);
un marcador repartido en tres o más fragmentos muy cortos puede escapar, y un fragmento
falso con el mismo ``ScriptBlockId`` insertado entre dos reales puede romper la unión.

Un solo hilo (el del colector de PowerShell): no usa bloqueos.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Final

MAX_BLOCKS: Final = 256
TTL_SECONDS: Final = 600.0
MAX_MESSAGES: Final = 100
MAX_BLOCK_CHARS: Final = 1 << 20
TAIL_CHARS: Final = 512
_MAX_ID_LEN: Final = 64
_MAX_DIGITS: Final = 6


@dataclass
class _Block:
    tail: str
    last_number: int
    chars: int
    last_seen: float
    oversize: bool = False


def _small_int(text: str) -> int | None:
    text = text.strip()
    if text.isascii() and text.isdigit() and len(text) <= _MAX_DIGITS:
        return int(text)
    return None


class ScriptBlockTracker:
    """Estado acotado para unir fragmentos del mismo ``ScriptBlockId``."""

    def __init__(
        self,
        *,
        max_blocks: int = MAX_BLOCKS,
        ttl_seconds: float = TTL_SECONDS,
        max_messages: int = MAX_MESSAGES,
        max_chars: int = MAX_BLOCK_CHARS,
        tail_chars: int = TAIL_CHARS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._blocks: OrderedDict[str, _Block] = OrderedDict()
        self._max_blocks = max_blocks
        self._ttl = ttl_seconds
        self._max_messages = max_messages
        self._max_chars = max_chars
        self._tail = tail_chars
        self._monotonic = monotonic
        self.evictions = 0
        self.expired = 0
        self.rejected = 0
        self.oversize = 0

    def __len__(self) -> int:
        return len(self._blocks)

    def stats(self) -> dict[str, int]:
        return {
            "open_blocks": len(self._blocks), "evictions": self.evictions,
            "expired": self.expired, "rejected": self.rejected, "oversize": self.oversize,
        }

    def _purge(self, now: float) -> None:
        while self._blocks:
            key, block = next(iter(self._blocks.items()))
            if now - block.last_seen < self._ttl:
                break
            del self._blocks[key]
            self.expired += 1

    def join(self, block_id: str, number: str, total: str, text: str) -> str:
        """Devuelve el valor de ``ScriptBlockJoined`` para este fragmento."""
        now = self._monotonic()
        self._purge(now)
        n = _small_int(number)
        t = _small_int(total)
        if (
            n is None or t is None or not 1 <= n <= t or t > self._max_messages
            or not block_id or len(block_id) > _MAX_ID_LEN
        ):
            self.rejected += 1
            return text
        if t == 1:
            self._blocks.pop(block_id, None)
            return text
        block = self._blocks.get(block_id)
        if block is None:
            if len(self._blocks) >= self._max_blocks:
                self._blocks.popitem(last=False)
                self.evictions += 1
            block = _Block(tail="", last_number=0, chars=0, last_seen=now)
            self._blocks[block_id] = block
        if block.oversize:
            joined = text
        else:
            joined = (block.tail if block.last_number == n - 1 else "") + text
            block.chars += len(text)
            if block.chars > self._max_chars:
                block.oversize = True
                block.tail = ""
                self.oversize += 1
        if not block.oversize:
            block.tail = text[-self._tail :]
        block.last_number = n
        block.last_seen = now
        self._blocks.move_to_end(block_id)
        if n >= t:
            del self._blocks[block_id]
        return joined
