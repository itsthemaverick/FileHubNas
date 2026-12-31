"""``winrt.windows.foundation`` — the few types the backends reference by name."""

from __future__ import annotations

import enum
from typing import Any


class PropertyValue:
    @staticmethod
    def create_string(value: str) -> str:
        return str(value)

    @staticmethod
    def create_uint8(value: int) -> int:
        return int(value)


class Guid:
    def __init__(self, raw: Any = None) -> None:
        self.raw = raw

    def __eq__(self, other: object) -> bool:
        return str(self) == str(other)

    def __hash__(self) -> int:
        return hash(str(self))

    def __str__(self) -> str:
        return str(self.raw)


class AsyncStatus(enum.IntEnum):
    started = 0
    completed = 1
    canceled = 2
    error = 3


class Uri:
    def __init__(self, raw: str) -> None:
        self.raw_uri = raw

    @property
    def absolute_uri(self) -> str:
        return self.raw_uri

    def __str__(self) -> str:
        return self.raw_uri
