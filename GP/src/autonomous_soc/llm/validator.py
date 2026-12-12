"""LLM output validation.

Validates LLM responses against JSON Schema schemas to ensure structured,
predictable output. Every LLM response must be validated before it is used
by the SOC system.
"""

from __future__ import annotations

import json
from typing import Any


class ValidationResult:
    """Result of validating an LLM output against a schema."""

    def __init__(
        self,
        valid: bool,
        data: dict[str, Any] | None = None,
        errors: list[str] | None = None,
    ) -> None:
        self.valid = valid
        self.data = data
        self.errors = errors or []

    def __bool__(self) -> bool:
        return self.valid


class OutputValidator:
    """Validates LLM outputs against JSON Schema schemas.

    Ensures that LLM outputs conform to expected schemas before they are
    used by the SOC system. This prevents malformed or unexpected outputs
    from causing downstream issues.
    """

    def __init__(self) -> None:
        self._schemas: dict[str, dict[str, Any]] = {}

    def register_schema(self, name: str, schema: dict[str, Any]) -> None:
        """Register a JSON Schema for validation."""
        self._schemas[name] = schema

    def validate(
        self,
        content: str,
        schema: dict[str, Any] | None = None,
        schema_name: str | None = None,
    ) -> ValidationResult:
        """Validate LLM output content against a schema.

        Args:
            content: The raw LLM output string (may contain markdown code
                blocks or other formatting).
            schema: JSON Schema to validate against.
            schema_name: Name of a previously registered schema.

        Returns:
            ValidationResult with parsed data if valid, errors otherwise.
        """
        # Extract JSON from the content (may be wrapped in markdown)
        extracted = self._extract_json(content)
        if extracted is None:
            return ValidationResult(
                valid=False,
                errors=["No valid JSON found in LLM output"],
            )

        # Determine which schema to use
        target_schema = schema
        if schema_name and schema_name in self._schemas:
            target_schema = self._schemas[schema_name]

        if target_schema is None:
            return ValidationResult(
                valid=False,
                errors=["No schema provided for validation"],
            )

        # Validate against schema
        try:
            self._validate_against_schema(extracted, target_schema)
        except ValidationError as exc:
            return ValidationResult(
                valid=False,
                errors=[str(exc)],
            )

        return ValidationResult(
            valid=True,
            data=extracted,
        )

    def _extract_json(self, content: str) -> dict[str, Any] | None:
        """Extract JSON from LLM output, handling markdown code blocks."""
        import json

        content = content.strip()

        # Try direct parse first
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            pass

        # Try extracting from markdown code blocks
        import re

        # Look for ```json ... ``` or ``` ... ```
        patterns = [
            r"```json\s*(.*?)\s*```",
            r"```\s*(.*?)\s*```",
        ]

        for pattern in patterns:
            matches = re.findall(pattern, content, re.DOTALL)
            for match in matches:
                try:
                    return json.loads(match.strip())
                except json.JSONDecodeError:
                    continue

        # Try finding any JSON-like object
        try:
            start = content.index("{")
            end = content.rindex("}") + 1
            return json.loads(content[start:end])
        except (ValueError, json.JSONDecodeError):
            pass

        return None

    def _validate_against_schema(
        self,
        data: dict[str, Any],
        schema: dict[str, Any],
    ) -> None:
        """Validate data against a JSON Schema.

        Implements a subset of JSON Schema validation sufficient for
        LLM output validation: type, required, properties, enum,
        minimum, maximum, minLength, maxLength, pattern, items,
        additionalProperties.
        """
        errors: list[str] = []
        self._validate_node(data, schema, "", errors)
        if errors:
            raise ValidationError("; ".join(errors))

    def _validate_node(
        self,
        data: Any,
        schema: dict[str, Any],
        path: str,
        errors: list[str],
    ) -> None:
        """Recursively validate a data node against a schema."""
        schema_type = schema.get("type")

        # Type validation
        if schema_type:
            if not self._check_type(data, schema_type):
                errors.append(f"{path or 'root'}: expected {schema_type}, got {type(data).__name__}")
                return

        # Enum validation
        if "enum" in schema:
            if data not in schema["enum"]:
                errors.append(f"{path or 'root'}: value {data!r} not in enum {schema['enum']}")

        # Minimum/maximum for numbers
        if isinstance(data, (int, float)):
            if "minimum" in schema and data < schema["minimum"]:
                errors.append(f"{path or 'root'}: value {data} below minimum {schema['minimum']}")
            if "maximum" in schema and data > schema["maximum"]:
                errors.append(f"{path or 'root'}: value {data} above maximum {schema['maximum']}")

        # Min/max length for strings
        if isinstance(data, str):
            if "minLength" in schema and len(data) < schema["minLength"]:
                errors.append(f"{path or 'root'}: string length {len(data)} below minimum {schema['minLength']}")
            if "maxLength" in schema and len(data) > schema["maxLength"]:
                errors.append(f"{path or 'root'}: string length {len(data)} above maximum {schema['maxLength']}")
            if "pattern" in schema:
                import re
                if not re.match(schema["pattern"], data):
                    errors.append(f"{path or 'root'}: string does not match pattern {schema['pattern']}")

        # Object validation
        if isinstance(data, dict) and schema_type == "object":
            required = schema.get("required", [])
            for req in required:
                if req not in data:
                    errors.append(f"{path or 'root'}: missing required property '{req}'")

            properties = schema.get("properties", {})
            for key, value in data.items():
                if key in properties:
                    prop_schema = properties[key]
                    new_path = f"{path}.{key}" if path else key
                    self._validate_node(value, prop_schema, new_path, errors)
                else:
                    # Check additionalProperties
                    if schema.get("additionalProperties") is False:
                        errors.append(f"{path}.{key}: additional property not allowed")

        # Array validation
        if isinstance(data, list) and schema_type == "array":
            if "minItems" in schema and len(data) < schema["minItems"]:
                errors.append(f"{path or 'root'}: array length {len(data)} below minimum {schema['minItems']}")
            if "maxItems" in schema and len(data) > schema["maxItems"]:
                errors.append(f"{path or 'root'}: array length {len(data)} above maximum {schema['maxItems']}")

            items_schema = schema.get("items")
            if items_schema:
                for i, item in enumerate(data):
                    new_path = f"{path}[{i}]"
                    self._validate_node(item, items_schema, new_path, errors)

    def _check_type(self, data: Any, type_name: str) -> bool:
        """Check if data matches the JSON Schema type."""
        if type_name == "string":
            return isinstance(data, str)
        if type_name == "number":
            return isinstance(data, (int, float)) and not isinstance(data, bool)
        if type_name == "integer":
            return isinstance(data, int) and not isinstance(data, bool)
        if type_name == "boolean":
            return isinstance(data, bool)
        if type_name == "array":
            return isinstance(data, list)
        if type_name == "object":
            return isinstance(data, dict)
        if type_name == "null":
            return data is None
        return True


class ValidationError(Exception):
    """Raised when schema validation fails."""
    pass


__all__ = [
    "ValidationResult",
    "OutputValidator",
    "ValidationError",
]
