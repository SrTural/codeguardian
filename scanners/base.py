"""Abstract base for deterministic CodeGuardian scanners."""
from __future__ import annotations

from abc import ABC, abstractmethod

from schemas.finding import Finding


class BaseScanner(ABC):
    """Contract for deterministic scanners.

    Implementations must be pure: no network, no filesystem I/O on the
    scanned content, no execution of scanned code. Returned findings must
    be deduplicated and sorted by (line, column, rule_id).
    """

    def __init__(self, filename: str = "<input>") -> None:
        self.filename = filename

    @abstractmethod
    def scan(self, code: str) -> list[Finding]:
        """Scan source code text and return findings."""
        raise NotImplementedError