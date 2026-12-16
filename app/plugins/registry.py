from __future__ import annotations

from typing import Protocol

from app.core.engine import HTTPResponse
from app.models.finding import Finding


class InspectionPlugin(Protocol):
    name: str

    def analyze(self, url: str, response: HTTPResponse) -> list[Finding]:
        """Analyze a response without sending additional requests."""


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, InspectionPlugin] = {}

    def register(self, plugin: InspectionPlugin) -> None:
        if not plugin.name or plugin.name in self._plugins:
            raise ValueError(f"Inspection plugin name is empty or already registered: {plugin.name!r}")
        self._plugins[plugin.name] = plugin

    def analyze(self, url: str, response: HTTPResponse) -> list[Finding]:
        findings: list[Finding] = []
        for plugin in self._plugins.values():
            findings.extend(plugin.analyze(url, response))
        return findings

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._plugins)
