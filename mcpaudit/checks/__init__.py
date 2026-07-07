from __future__ import annotations

from abc import ABC, abstractmethod

from mcpaudit.findings import Finding


class Check(ABC):
    @abstractmethod
    def run(self, tools: list) -> list[Finding]:
        """Run the check against an enumerated MCP tool inventory."""
