"""Security knowledge graph foundation.

Entities and relationships supporting correlation and investigation.
"""

from __future__ import annotations

from autonomous_soc.core.logging import get_logger

logger = get_logger(__name__)


class KnowledgeGraph:
    """In-memory knowledge graph (foundation stub)."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: list[tuple[str, str, str]] = []

    def add_node(self, entity_id: str, properties: dict) -> None:
        self.nodes[entity_id] = properties
        logger.debug("Node added", extra={"entity_id": entity_id})

    def add_edge(self, src: str, dst: str, relationship: str) -> None:
        self.edges.append((src, dst, relationship))


__all__ = ["KnowledgeGraph"]
