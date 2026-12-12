"""Dataset management for evaluation benchmarks.

Provides dataset loading, validation, and ground-truth management for
evaluation of SOC capabilities. All datasets must have ground truth labels
for valid evaluation.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.evaluation.framework import Dataset, DatasetSample

logger = get_logger(__name__)


class DatasetLoader:
    """Loads and manages benchmark datasets for evaluation.

    Datasets must contain ground truth labels for valid evaluation.
    Without ground truth, metrics cannot be computed.
    """

    def __init__(self, datasets_dir: str | None = None) -> None:
        self.datasets_dir = datasets_dir or "datasets/evaluation"
        self._datasets: dict[str, Dataset] = {}
        self._loaded = False

    def load_dataset(self, dataset_id: str) -> Dataset | None:
        """Load a dataset by ID.

        Args:
            dataset_id: Identifier of the dataset to load.

        Returns:
            Dataset object or None if not found.
        """
        if dataset_id in self._datasets:
            return self._datasets[dataset_id]

        dataset_file = self.datasets_dir / f"{dataset_id}.json"
        if not dataset_file.exists():
            logger.warning("Dataset not found: %s", dataset_id)
            return None

        try:
            with open(dataset_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            samples = []
            for item in data.get("samples", []):
                sample = DatasetSample(
                    sample_id=item.get("sample_id", str(uuid4())),
                    source=item.get("source", ""),
                    source_type=item.get("source_type", ""),
                    event_type=item.get("event_type", ""),
                    ground_truth=item.get("ground_truth", {}),
                    expected_finding=item.get("expected_finding"),
                    expected_severity=item.get("expected_severity"),
                    expected_mitre_techniques=item.get("expected_mitre_techniques", []),
                    metadata=item.get("metadata"),
                )
                samples.append(sample)

            dataset = Dataset(
                dataset_id=data.get("dataset_id", dataset_id),
                name=data.get("name", dataset_id),
                description=data.get("description", ""),
                samples=samples,
                version=data.get("version", "1.0"),
                created_at=data.get("created_at", ""),
                metadata=data.get("metadata"),
            )

            self._datasets[dataset.dataset_id] = dataset
            return dataset

        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to load dataset %s: %s", dataset_id, exc)
            return None

    def list_datasets(self) -> list[str]:
        """List available dataset IDs."""
        return list(self._datasets.keys())

    def get_dataset_count(self) -> int:
        """Get total number of loaded datasets."""
        return len(self._datasets)

    def validate_dataset(self, dataset: Dataset) -> dict[str, Any]:
        """Validate a dataset for evaluation readiness.

        Checks:
        - Has samples
        - Samples have ground truth
        - Samples have required fields

        Returns validation result with any issues found.
        """
        issues: list[str] = []

        if not dataset.samples:
            issues.append("Dataset has no samples")
            return {"valid": False, "issues": issues}

        missing_ground_truth = 0
        for sample in dataset.samples:
            if not sample.ground_truth:
                missing_ground_truth += 1

        if missing_ground_truth > 0:
            issues.append(f"{missing_ground_truth} samples missing ground truth")

        return {
            "valid": len(issues) == 0,
            "sample_count": len(dataset.samples),
            "samples_with_ground_truth": len(dataset.samples) - missing_ground_truth,
            "issues": issues,
        }


__all__ = ["DatasetLoader", "DatasetSample", "Dataset"]

