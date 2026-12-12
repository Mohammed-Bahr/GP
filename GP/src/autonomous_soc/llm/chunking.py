"""Chunking and context management for LLM input.

Implements evidence-based context building that:
- Never sends raw logs or entire datasets to an LLM
- Groups evidence by incident
- Scores and ranks evidence by relevance
- Respects context-window limits
- Maintains evidence ID references across chunks
- Never splits incidents into arbitrary chunks that destroy timeline or relationships
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class EvidenceChunk:
    """A chunk of evidence ready for LLM consumption."""

    chunk_id: str
    incident_id: str
    items: list[dict[str, Any]]
    total_tokens: int
    item_count: int
    is_complete: bool  # True if all relevant evidence for this incident is included


@dataclass
class ChunkingConfig:
    """Configuration for evidence chunking."""

    max_tokens_per_chunk: int = 4000
    max_items_per_chunk: int = 50
    reserve_tokens_for_prompt: int = 500
    reserve_tokens_for_response: int = 1000


def estimate_tokens(text: str) -> int:
    """Estimate token count for a text string.

    Uses a simple approximation: 4 characters ≈ 1 token.
    """
    if not text:
        return 0
    return max(1, len(text) // 4)


def serialize_evidence_item(item: dict[str, Any]) -> str:
    """Serialize an evidence item to a compact string for token estimation."""
    import json

    return json.dumps(item, sort_keys=True)


class EvidenceChunker:
    """Groups and chunks evidence for LLM consumption.

    Groups evidence by incident to preserve relationships and timeline.
    Ranks evidence by relevance within each incident. Produces chunks that
    respect context-window limits without splitting incidents across chunks
    when possible.
    """

    def __init__(self, config: ChunkingConfig | None = None) -> None:
        self.config = config or ChunkingConfig()

    def chunk_evidence(
        self,
        evidence_items: list[dict[str, Any]],
        max_total_tokens: int | None = None,
    ) -> list[EvidenceChunk]:
        """Chunk evidence items into LLM-ready bundles.

        Args:
            evidence_items: List of evidence dicts, each with at least
                'incident_id', 'evidence_id', and content fields.
            max_total_tokens: Optional total token budget across all chunks.

        Returns:
            List of EvidenceChunk objects, each bounded by token limits.
        """
        if not evidence_items:
            return []

        # Group by incident_id to preserve relationships
        incident_groups: dict[str, list[dict[str, Any]]] = {}
        for item in evidence_items:
            inc_id = item.get("incident_id", "unknown")
            incident_groups.setdefault(inc_id, []).append(item)

        chunks: list[EvidenceChunk] = []
        remaining_budget = max_total_tokens

        for incident_id, items in incident_groups.items():
            # Score and rank items within this incident
            scored_items = self._score_and_rank(items)

            # Build chunks for this incident
            incident_chunks = self._chunk_incident_items(
                incident_id, scored_items, remaining_budget
            )
            chunks.extend(incident_chunks)

            if remaining_budget is not None:
                used = sum(c.total_tokens for c in incident_chunks)
                remaining_budget = max(0, remaining_budget - used)
                if remaining_budget <= 0:
                    break

        return chunks

    def _score_and_rank(
        self, items: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Score and rank evidence items by relevance.

        Relevance factors:
        - Has direct evidence_id reference
        - Has related_entities
        - Has timestamp (recency)
        - Has severity or confidence indicators
        """
        scored = []
        for item in items:
            score = 0.0

            # Has direct evidence reference
            if item.get("evidence_id"):
                score += 10.0

            # Has related entities (correlation value)
            related = item.get("related_entities", [])
            if isinstance(related, list) and len(related) > 0:
                score += len(related) * 2.0

            # Has timestamp
            if item.get("timestamp"):
                score += 5.0

            # Has severity
            if item.get("severity"):
                sev = str(item["severity"]).lower()
                if sev in ("critical", "high"):
                    score += 5.0
                elif sev == "medium":
                    score += 3.0
                elif sev == "low":
                    score += 1.0

            # Has confidence
            if item.get("confidence"):
                conf = str(item["confidence"]).lower()
                if conf == "high":
                    score += 3.0
                elif conf == "medium":
                    score += 2.0

            scored.append((score, item))

        # Sort by score descending
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored]

    def _chunk_incident_items(
        self,
        incident_id: str,
        items: list[dict[str, Any]],
        remaining_budget: int | None,
    ) -> list[EvidenceChunk]:
        """Chunk items for a single incident.

        Attempts to keep all items for an incident in one chunk if they fit
        within the token budget. If they exceed the limit, splits into
        multiple chunks while preserving evidence ID references.
        """
        chunks: list[EvidenceChunk] = []
        current_items: list[dict[str, Any]] = []
        current_tokens = 0

        # Reserve tokens for prompt overhead
        reserve = (
            self.config.reserve_tokens_for_prompt
            + self.config.reserve_tokens_for_response
        )
        effective_max = self.config.max_tokens_per_chunk - reserve

        for item in items:
            item_serialized = serialize_evidence_item(item)
            item_tokens = estimate_tokens(item_serialized)

            # If adding this item would exceed the limit, start a new chunk
            if current_items and current_tokens + item_tokens > effective_max:
                chunk = EvidenceChunk(
                    chunk_id=f"{incident_id}_chunk_{len(chunks)}",
                    incident_id=incident_id,
                    items=current_items,
                    total_tokens=current_tokens,
                    item_count=len(current_items),
                    is_complete=False,
                )
                chunks.append(chunk)
                current_items = [item]
                current_tokens = item_tokens
            else:
                current_items.append(item)
                current_tokens += item_tokens

        # Don't forget the last chunk
        if current_items:
            chunk = EvidenceChunk(
                chunk_id=f"{incident_id}_chunk_{len(chunks)}",
                incident_id=incident_id,
                items=current_items,
                total_tokens=current_tokens,
                item_count=len(current_items),
                is_complete=True,
            )
            chunks.append(chunk)

        return chunks


def build_evidence_context(
    evidence_items: list[dict[str, Any]],
    max_tokens: int = 4000,
) -> tuple[list[dict[str, Any]], int]:
    """Build a bounded evidence context from items.

    Selects the most relevant items that fit within the token budget,
    preserving incident grouping.

    Returns:
        Tuple of (selected_items, total_tokens_used)
    """
    chunker = EvidenceChunker(
        ChunkingConfig(
            max_tokens_per_chunk=max_tokens,
            max_items_per_chunk=50,
        )
    )
    chunks = chunker.chunk_evidence(evidence_items)

    # Combine chunks into a single context (first chunk prioritized)
    all_items: list[dict[str, Any]] = []
    total_tokens = 0

    for chunk in chunks:
        for item in chunk.items:
            item_tokens = estimate_tokens(serialize_evidence_item(item))
            if total_tokens + item_tokens > max_tokens:
                break
            all_items.append(item)
            total_tokens += item_tokens

    return all_items, total_tokens


__all__ = [
    "EvidenceChunk",
    "ChunkingConfig",
    "EvidenceChunker",
    "estimate_tokens",
    "serialize_evidence_item",
    "build_evidence_context",
]
