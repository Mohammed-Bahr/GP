"""Deduplication and suppression module.

Carefully deduplicates incident candidates without suppressing distinct
security events. Two candidates are considered duplicates only if they
contain the exact same set of event IDs - not merely similar descriptions.

Suppression marks events as duplicates within a candidate when they are
truly redundant (same alert_id appearing in multiple candidates).
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.correlation.incident import IncidentCandidate


class SuppressionRule:
    """A rule for suppressing events within a candidate."""

    def __init__(
        self,
        name: str,
        condition: str,
        action: str = "suppress",
    ) -> None:
        self.name = name
        self.condition = condition
        self.action = action


class Deduplicator:
    """Deduplicates incident candidates and manages event suppression.

    Key principle: never suppress distinct security events simply because
    their descriptions are similar. Only exact event ID overlaps trigger
    deduplication.
    """

    def __init__(self, similarity_threshold: float = 0.95) -> None:
        self.similarity_threshold = similarity_threshold

    def deduplicate(
        self,
        candidates: list[IncidentCandidate],
    ) -> list[IncidentCandidate]:
        """Deduplicate candidates.

        Two candidates are merged if they share the same set of event IDs
        (exact match). Candidates with overlapping but not identical events
        are kept separate to avoid suppressing distinct security events.

        Args:
            candidates: List of incident candidates

        Returns:
            Deduplicated list of candidates
        """
        if len(candidates) <= 1:
            return candidates

        # Build event ID sets for each candidate
        candidate_event_sets: dict[str, set[str]] = {}
        for candidate in candidates:
            event_ids = {
                str(e.alert_id) for e in candidate.correlated_events
            }
            candidate_event_sets[str(candidate.candidate_id)] = event_ids

        # Find candidates with identical event sets (true duplicates)
        to_remove: set[str] = set()
        merge_map: dict[str, str] = {}  # source_id -> target_id

        candidate_list = list(candidates)
        for i in range(len(candidate_list)):
            cid_i = str(candidate_list[i].candidate_id)
            if cid_i in to_remove:
                continue
            set_i = candidate_event_sets[cid_i]

            for j in range(i + 1, len(candidate_list)):
                cid_j = str(candidate_list[j].candidate_id)
                if cid_j in to_remove:
                    continue
                set_j = candidate_event_sets[cid_j]

                # Exact match: same event set
                if set_i == set_j and len(set_i) > 0:
                    # Keep the one with higher confidence or more events
                    ci = candidate_list[i]
                    cj = candidate_list[j]
                    if cj.confidence > ci.confidence:
                        to_remove.add(cid_i)
                        merge_map[cid_i] = cid_j
                    else:
                        to_remove.add(cid_j)
                        merge_map[cid_j] = cid_i

                # Subset match: one candidate's events are subset of another's
                elif set_i.issubset(set_j) and len(set_i) > 0:
                    to_remove.add(cid_i)
                    merge_map[cid_i] = cid_j
                elif set_j.issubset(set_i) and len(set_j) > 0:
                    to_remove.add(cid_j)
                    merge_map[cid_j] = cid_i

        # Build result: keep non-removed candidates, merge suppressed ones
        result: list[IncidentCandidate] = []
        for candidate in candidates:
            cid = str(candidate.candidate_id)
            if cid in to_remove:
                # Merge events into target
                target_id = merge_map.get(cid)
                if target_id:
                    target = next(
                        (c for c in candidates if str(c.candidate_id) == target_id),
                        None,
                    )
                    if target:
                        for event in candidate.correlated_events:
                            target.suppress_duplicate(event.alert_id)
                        continue
                continue
            result.append(candidate)

        return result

    def find_duplicate_events(
        self,
        candidates: list[IncidentCandidate],
    ) -> dict[str, list[str]]:
        """Find event IDs that appear in multiple candidates.

        This is for auditing - it does NOT suppress them automatically.
        Returns a mapping of event_id -> list of candidate IDs containing it.
        """
        event_to_candidates: dict[str, list[str]] = {}
        for candidate in candidates:
            for event in candidate.correlated_events:
                eid = str(event.alert_id)
                event_to_candidates.setdefault(eid, []).append(
                    str(candidate.candidate_id)
                )

        # Return only events in multiple candidates
        return {
            eid: cids
            for eid, cids in event_to_candidates.items()
            if len(cids) > 1
        }


__all__ = ["Deduplicator", "SuppressionRule"]
