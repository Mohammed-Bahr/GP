"""Application composition root and runtime."""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.config import AppConfig, load_config
from autonomous_soc.core.exceptions import AutonomousSocError
from autonomous_soc.core.health import HealthRegistry
from autonomous_soc.core.logging import get_logger, setup_logging

logger = get_logger(__name__)


class AutonomousSocApp:
    """Central application runtime.

    Wires configuration, logging, health registry, and module adapters. Modules are
    intentionally lazy so the CLI can validate config and show status without
    initializing heavy components.
    """

    def __init__(self, config: AppConfig | None = None, config_path: str | None = None) -> None:
        self.config = config or load_config(config_path)
        setup_logging(level=self.config.log_level, json_logs=self.config.json_logs)
        self.health = HealthRegistry()
        self._modules: dict[str, Any] = {}
        self._initialized = False
        logger.info("Application created", extra={"profile": self.config.profile})

    def register_module(self, name: str, module: Any) -> None:
        self._modules[name] = module
        logger.debug("Module registered", extra={"module": name})

    def get_module(self, name: str) -> Any:
        if name not in self._modules:
            raise AutonomousSocError(f"Module not registered: {name}")
        return self._modules[name]

    def initialize(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        logger.info("Application initialized", extra={"modules": list(self._modules)})

    def health_status(self) -> dict[str, Any]:
        results = self.health.check_all()
        return {
            "overall": self.health.overall_status().value,
            "checks": {name: r.to_dict() for name, r in results.items()},
        }

    def shutdown(self) -> None:
        logger.info("Application shutting down")
