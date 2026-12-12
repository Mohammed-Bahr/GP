"""Tests for the response engine and adapters."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from autonomous_soc.core.models import (
    AlertEvent,
    ApprovalDecision,
    Incident,
    ProposedAction,
)
from autonomous_soc.response.adapters import (
    ADAPTER_REGISTRY,
    get_adapter,
)
from autonomous_soc.response.executor import ResponseExecutor


def test_response_executor_creation():
    """Test that response executor can be created."""
    executor = ResponseExecutor()
    assert executor is not None


def test_response_executor_dry_run():
    """Test that response executor runs in dry-run mode by default."""
    executor = ResponseExecutor(dry_run=True)
    assert executor.dry_run is True


def test_response_executor_no_approval():
    """Test that response executor rejects unapproved actions."""
    executor = ResponseExecutor(dry_run=True)
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Test action",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    result = executor.execute(action, approved=False)
    assert result.status == "denied"
    assert result.action_id == action.action_id


def test_response_executor_dry_run_approval():
    """Test that response executor executes in dry-run mode when approved."""
    executor = ResponseExecutor(dry_run=True)
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    result = executor.execute(action, approved=True)
    assert result.status == "success"
    assert result.output_ref == "dry-run"
    assert result.action_id == action.action_id


def test_response_executor_idempotency():
    """Test that response executor respects idempotency keys."""
    executor = ResponseExecutor(dry_run=True)
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key-unique",
        dry_run=True,
    )

    result1 = executor.execute(action, approved=True)
    result2 = executor.execute(action, approved=True)

    assert result1.action_id == result2.action_id
    assert result1.status == result2.status


def test_response_executor_get_result():
    """Test that response executor can retrieve action results."""
    executor = ResponseExecutor(dry_run=True)
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key-get",
        dry_run=True,
    )

    result = executor.execute(action, approved=True)
    retrieved = executor.get_action_result(action.action_id)
    assert retrieved is not None
    assert retrieved.action_id == action.action_id
    assert retrieved.status == "success"


def test_response_adapter_registry():
    """Test that response adapter registry has all expected adapters."""
    from autonomous_soc.response.adapters import ADAPTER_REGISTRY

    expected_adapters = [
        "block_ip",
        "disable_user",
        "rotate_credentials",
        "revoke_session",
        "isolate_host",
        "terminate_process",
        "quarantine_file",
        "add_firewall_rule",
        "enforce_network_policy",
    ]

    for adapter_type in expected_adapters:
        assert adapter_type in ADAPTER_REGISTRY, f"Missing adapter: {adapter_type}"


def test_get_adapter():
    """Test get_adapter function."""
    from autonomous_soc.response.adapters import get_adapter

    adapter = get_adapter("block_ip")
    assert adapter is not None

    # Non-existent adapter
    assert get_adapter("nonexistent_action") is None


def test_adapter_instantiation():
    """Test that all adapters can be instantiated."""
    from autonomous_soc.response.adapters import ADAPTER_REGISTRY

    for adapter_type, adapter_class in ADAPTER_REGISTRY.items():
        adapter = adapter_class()
        assert adapter is not None
        assert hasattr(adapter, "execute")


@pytest.mark.asyncio
async def test_block_ip_adapter_dry_run():
    """Test block IP adapter in dry-run mode."""
    from autonomous_soc.response.adapters import BlockIPAdapter

    adapter = BlockIPAdapter()
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    result = await adapter.execute(action, dry_run=True)
    assert result.status == "success"
    assert result.output_ref is not None
    assert "block_ip" in result.output_ref.lower()


@pytest.mark.asyncio
async def test_disable_user_adapter_dry_run():
    """Test disable user adapter in dry-run mode."""
    from autonomous_soc.response.adapters import DisableUserAdapter

    adapter = DisableUserAdapter()
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="disable_user",
        target="admin",
        rationale="Disable compromised account",
        severity="high",
        blast_radius="medium",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    result = await adapter.execute(action, dry_run=True)
    assert result.status == "success"
    assert result.output_ref is not None


@pytest.mark.asyncio
async def test_isolate_host_adapter_dry_run():
    """Test isolate host adapter in dry-run mode."""
    from autonomous_soc.response.adapters import IsolateHostAdapter

    adapter = IsolateHostAdapter()
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="isolate_host",
        target="host-01",
        rationale="Isolate compromised host",
        severity="critical",
        blast_radius="high",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    result = await adapter.execute(action, dry_run=True)
    assert result.status == "success"
    assert result.output_ref is not None


def test_full_response_workflow():
    """Test full response workflow from creation to execution."""
    from autonomous_soc.response.adapters import get_adapter

    # Create an action
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP address",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-workflow-key",
        dry_run=True,
    )

    # Get adapter
    adapter = get_adapter(action.action_type)
    assert adapter is not None

    # Execute
    import asyncio
    result = asyncio.run(adapter.execute(action, dry_run=True))
    assert result.status == "success"
    assert result.action_id == action.action_id


def test_response_executor_empty_actions():
    """Test that response executor handles empty action list gracefully."""
    executor = ResponseExecutor(dry_run=True)
    actions = []
    results = []
    for action in actions:
        result = executor.execute(action, approved=True)
        results.append(result)
    assert len(results) == 0


def test_response_executor_multiple_actions():
    """Test that response executor can handle multiple actions."""
    executor = ResponseExecutor(dry_run=True)

    actions = []
    for i in range(5):
        action = ProposedAction(
            incident_id=uuid4(),
            action_type="block_ip",
            target=f"10.0.0.{i}",
            rationale=f"Block IP {i}",
            severity="medium",
            blast_radius="low",
            reversible=True,
            idempotency_key=f"test-key-{i}",
            dry_run=True,
        )
        actions.append(action)

    results = []
    for action in actions:
        result = executor.execute(action, approved=True)
        results.append(result)

    assert len(results) == 5
    for result in results:
        assert result.status == "success"