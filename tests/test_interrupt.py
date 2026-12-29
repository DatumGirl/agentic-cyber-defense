"""
Tests for LangGraph interrupt mechanism for human-in-the-loop approval.

Tests cover:
- Interrupt triggers for Crown Jewel actions
- Interrupt triggers for high blast radius
- Approve path isolates Crown Jewels
- Reject path skips isolation
- Audit logs record approver identity
- Resume with Command(resume=...)
"""

import pytest
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

from agentic_cyber_defense.models import (
    GraphState, PipelinePhase,
    SecurityEvent, EventSource, EventSeverity,
    Attack, Incident, MitreAttackTactic,
    Asset, CriticalityTier, AssetType,
    AttackGraph, AttackGraphNode, NodeType,
    IsolationAction, IsolationMethod, IsolationStatus,
    MitigationPlan, MitigationPriority,
    ApprovalResumePayload, ActionApprovalDecision, ActionDecision,
    InterruptPayload, Approval, ApprovalStatus,
    AuditLog, AuditAction,
)
from agentic_cyber_defense.agents.nodes import HumanApprovalNode
from agentic_cyber_defense.adapters import MockNotificationAdapter


@pytest.fixture
def mock_notification_adapter():
    """Create a mock notification adapter."""
    return MockNotificationAdapter()


@pytest.fixture
def approval_node(mock_notification_adapter):
    """Create a HumanApprovalNode with mock adapters."""
    return HumanApprovalNode(notification_adapter=mock_notification_adapter)


@pytest.fixture
def base_state():
    """Create a base GraphState with minimal data."""
    return GraphState(
        run_id="test-run-001",
        phase=PipelinePhase.GUARDRAIL_CHECK,
        raw_events=[{"id": "evt-001", "type": "test"}],
        confidence_threshold=0.7
    )


@pytest.fixture
def state_with_crown_jewel_action(base_state):
    """Create a state with a Crown Jewel isolation action pending approval."""
    # Create a Crown Jewel action
    crown_jewel_action = IsolationAction(
        action_id="iso-crown-001",
        incident_id="INC-001",
        target_asset_id="i-db-prod-001",
        target_asset_name="prod-database-001",
        method=IsolationMethod.SECURITY_GROUP,
        status=IsolationStatus.PENDING_APPROVAL,
        is_crown_jewel=True,
        requires_approval=True,
        reason="Database server compromised in attack"
    )
    
    # Create incident
    incident = Incident(
        incident_id="INC-001",
        incident_type="data_exfiltration",
        title="Data Exfiltration Attack",
        priority="critical",
        crown_jewel_involved=True
    )
    
    # Create attack
    attack = Attack(
        attack_id="ATK-001",
        attack_type="data_exfiltration",
        primary_tactic=MitreAttackTactic.EXFILTRATION,
        confidence_score=0.85,
        severity_score=8.5
    )
    
    # Create attack graph with high blast radius
    attack_graph = AttackGraph(
        graph_id="graph-001",
        incident_id="INC-001",
        blast_radius_count=4,
        blast_radius_score=0.8  # 80% > 70% threshold
    )
    
    return base_state.model_copy(update={
        "isolation_actions": [crown_jewel_action],
        "incident": incident,
        "attacks": [attack],
        "attack_graph": attack_graph
    })


@pytest.fixture
def state_with_low_priority_action(base_state):
    """Create a state with only low-priority (non-Crown Jewel) actions."""
    low_priority_action = IsolationAction(
        action_id="iso-low-001",
        incident_id="INC-001",
        target_asset_id="i-web-dev-001",
        target_asset_name="dev-web-server",
        method=IsolationMethod.SECURITY_GROUP,
        status=IsolationStatus.PENDING_APPROVAL,
        is_crown_jewel=False,
        requires_approval=False,
        reason="Development server in attack path"
    )
    
    incident = Incident(
        incident_id="INC-001",
        incident_type="reconnaissance",
        title="Reconnaissance Activity",
        priority="medium",
        crown_jewel_involved=False
    )
    
    attack = Attack(
        attack_id="ATK-001",
        attack_type="reconnaissance",
        primary_tactic=MitreAttackTactic.DISCOVERY,
        confidence_score=0.9,
        severity_score=5.0
    )
    
    # Low blast radius
    attack_graph = AttackGraph(
        graph_id="graph-001",
        incident_id="INC-001",
        blast_radius_count=1,
        blast_radius_score=0.2  # 20% < 70% threshold
    )
    
    return base_state.model_copy(update={
        "isolation_actions": [low_priority_action],
        "incident": incident,
        "attacks": [attack],
        "attack_graph": attack_graph
    })


class TestRequiresInterrupt:
    """Tests for the _requires_interrupt method."""
    
    def test_crown_jewel_requires_interrupt(self, approval_node, state_with_crown_jewel_action):
        """Crown Jewel actions should require interrupt."""
        assert approval_node._requires_interrupt(state_with_crown_jewel_action) is True
    
    def test_low_priority_does_not_require_interrupt(self, approval_node, state_with_low_priority_action):
        """Low priority actions should not require interrupt."""
        assert approval_node._requires_interrupt(state_with_low_priority_action) is False
    
    def test_high_blast_radius_requires_interrupt(self, approval_node, base_state):
        """High blast radius (>70%) should require interrupt even without Crown Jewels."""
        action = IsolationAction(
            action_id="iso-001",
            incident_id="INC-001",
            target_asset_id="i-web-001",
            method=IsolationMethod.SECURITY_GROUP,
            status=IsolationStatus.PENDING_APPROVAL,
            is_crown_jewel=False
        )
        
        attack_graph = AttackGraph(
            graph_id="graph-001",
            incident_id="INC-001",
            blast_radius_score=0.75  # 75% > 70%
        )
        
        attack = Attack(
            attack_id="ATK-001",
            attack_type="test",
            primary_tactic=MitreAttackTactic.INITIAL_ACCESS,
            confidence_score=0.9
        )
        
        state = base_state.model_copy(update={
            "isolation_actions": [action],
            "attack_graph": attack_graph,
            "attacks": [attack]
        })
        
        assert approval_node._requires_interrupt(state) is True
    
    def test_low_confidence_requires_interrupt(self, approval_node, base_state):
        """Low confidence (<threshold) should require interrupt."""
        action = IsolationAction(
            action_id="iso-001",
            incident_id="INC-001",
            target_asset_id="i-web-001",
            method=IsolationMethod.SECURITY_GROUP,
            status=IsolationStatus.PENDING_APPROVAL,
            is_crown_jewel=False
        )
        
        attack = Attack(
            attack_id="ATK-001",
            attack_type="test",
            primary_tactic=MitreAttackTactic.INITIAL_ACCESS,
            confidence_score=0.5  # 50% < 70% threshold
        )
        
        state = base_state.model_copy(update={
            "isolation_actions": [action],
            "attacks": [attack],
            "confidence_threshold": 0.7
        })
        
        assert approval_node._requires_interrupt(state) is True


class TestBuildInterruptPayload:
    """Tests for the _build_interrupt_payload method."""
    
    def test_payload_includes_incident_summary(self, approval_node, state_with_crown_jewel_action):
        """Interrupt payload should include incident summary."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        
        assert payload.incident_id == "INC-001"
        assert "type" in payload.incident_summary
        assert payload.incident_summary["type"] == "data_exfiltration"
    
    def test_payload_includes_attack_summary(self, approval_node, state_with_crown_jewel_action):
        """Interrupt payload should include attack summary."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        
        assert len(payload.attack_summary) == 1
        assert payload.attack_summary[0]["tactic"] == MitreAttackTactic.EXFILTRATION.value
    
    def test_payload_includes_proposed_actions(self, approval_node, state_with_crown_jewel_action):
        """Interrupt payload should include proposed isolation actions."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        
        assert len(payload.proposed_actions) == 1
        assert payload.proposed_actions[0]["action_id"] == "iso-crown-001"
        assert payload.proposed_actions[0]["is_crown_jewel"] is True
    
    def test_payload_includes_risk_assessment(self, approval_node, state_with_crown_jewel_action):
        """Interrupt payload should include risk assessment."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        
        assert "blast_radius_percent" in payload.risk_assessment
        assert "crown_jewels_at_risk" in payload.risk_assessment
        assert payload.risk_assessment["blast_radius_percent"] == 0.8
    
    def test_payload_has_timeout(self, approval_node, state_with_crown_jewel_action):
        """Interrupt payload should have timeout settings."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        
        assert payload.timeout_minutes == 30
        assert len(payload.escalation_contacts) > 0


class TestApplyResumeDecisions:
    """Tests for the _apply_resume_decisions method."""
    
    def test_approve_decision_updates_action(self, approval_node, state_with_crown_jewel_action):
        """Approve decision should update action to APPROVED status."""
        resume_payload = ApprovalResumePayload(
            approver="analyst@example.com",
            approver_role="Security Analyst",
            decisions=[
                ActionApprovalDecision(
                    action_id="iso-crown-001",
                    decision=ActionDecision.APPROVE,
                    reason="Confirmed threat"
                )
            ]
        )
        
        result = approval_node._apply_resume_decisions(
            state_with_crown_jewel_action, 
            resume_payload
        )
        
        action = result.isolation_actions[0]
        assert action.status == IsolationStatus.APPROVED
        assert action.approved_by == "analyst@example.com"
    
    def test_reject_decision_updates_action(self, approval_node, state_with_crown_jewel_action):
        """Reject decision should update action to REJECTED status."""
        resume_payload = ApprovalResumePayload(
            approver="analyst@example.com",
            approver_role="Security Analyst",
            decisions=[
                ActionApprovalDecision(
                    action_id="iso-crown-001",
                    decision=ActionDecision.REJECT,
                    reason="False positive"
                )
            ]
        )
        
        result = approval_node._apply_resume_decisions(
            state_with_crown_jewel_action, 
            resume_payload
        )
        
        action = result.isolation_actions[0]
        assert action.status == IsolationStatus.REJECTED
        assert action.approved_by == "analyst@example.com"
    
    def test_modify_decision_applies_changes(self, approval_node, state_with_crown_jewel_action):
        """Modify decision should apply modifications and approve."""
        resume_payload = ApprovalResumePayload(
            approver="analyst@example.com",
            approver_role="Security Analyst",
            decisions=[
                ActionApprovalDecision(
                    action_id="iso-crown-001",
                    decision=ActionDecision.MODIFY,
                    reason="Changed isolation method",
                    modifications={"method": "nacl"}
                )
            ]
        )
        
        result = approval_node._apply_resume_decisions(
            state_with_crown_jewel_action, 
            resume_payload
        )
        
        action = result.isolation_actions[0]
        assert action.status == IsolationStatus.APPROVED
        assert action.method == IsolationMethod.NACL
    
    def test_approval_creates_audit_record(self, approval_node, state_with_crown_jewel_action):
        """Approval should create an Approval record with approver identity."""
        resume_payload = ApprovalResumePayload(
            approver="senior-analyst@example.com",
            approver_role="Senior Security Analyst",
            decisions=[
                ActionApprovalDecision(
                    action_id="iso-crown-001",
                    decision=ActionDecision.APPROVE,
                    reason="Confirmed critical threat"
                )
            ],
            ip_address="10.0.0.100"
        )
        
        result = approval_node._apply_resume_decisions(
            state_with_crown_jewel_action, 
            resume_payload
        )
        
        assert len(result.approvals) == 1
        approval = result.approvals[0]
        assert approval.approved_by == "senior-analyst@example.com"
        assert approval.approver_role == "Senior Security Analyst"
        assert approval.ip_address == "10.0.0.100"
        assert approval.status == ApprovalStatus.APPROVED


class TestAutoApprove:
    """Tests for auto-approval of low-priority actions."""
    
    @pytest.mark.asyncio
    async def test_low_priority_auto_approved(self, approval_node, state_with_low_priority_action):
        """Low priority actions should be auto-approved without interrupt."""
        # Mock the interrupt at the langgraph.types level where it's imported
        with patch('langgraph.types.interrupt') as mock_interrupt:
            result = await approval_node.execute(state_with_low_priority_action)
            
            # Interrupt should not be called for low priority
            mock_interrupt.assert_not_called()
            
            # Action should be auto-approved
            action = result.isolation_actions[0]
            assert action.status == IsolationStatus.APPROVED
            assert action.approved_by == "system-auto"


class TestAuditTrail:
    """Tests for audit trail recording."""
    
    @pytest.mark.asyncio
    async def test_approval_request_logged(self, approval_node, state_with_low_priority_action):
        """Approval requests should be logged to audit trail."""
        result = await approval_node.execute(state_with_low_priority_action)
        
        # Should have audit log entries
        assert len(result.audit_logs) > 0
        
        # Find the approval-related log
        approval_logs = [
            log for log in result.audit_logs 
            if log.action in [AuditAction.APPROVAL_REQUESTED, AuditAction.APPROVAL_GRANTED]
        ]
        assert len(approval_logs) > 0
    
    def test_approver_identity_in_audit(self, approval_node, state_with_crown_jewel_action):
        """Approver identity should be recorded in audit logs."""
        resume_payload = ApprovalResumePayload(
            approver="admin@example.com",
            approver_role="Security Admin",
            decisions=[
                ActionApprovalDecision(
                    action_id="iso-crown-001",
                    decision=ActionDecision.APPROVE,
                    reason="Emergency response"
                )
            ]
        )
        
        result = approval_node._apply_resume_decisions(
            state_with_crown_jewel_action, 
            resume_payload
        )
        
        # Check approval record has approver identity
        approval = result.approvals[0]
        assert approval.approved_by == "admin@example.com"
        assert approval.approver_role == "Security Admin"


class TestInterruptPayloadDisplay:
    """Tests for interrupt payload display text generation."""
    
    def test_display_text_includes_key_info(self, approval_node, state_with_crown_jewel_action):
        """Display text should include key information for approvers."""
        payload = approval_node._build_interrupt_payload(state_with_crown_jewel_action)
        display = payload.to_display_text()
        
        assert "APPROVAL REQUIRED" in display
        assert "INC-001" in display
        assert "CROWN JEWEL" in display or "crown_jewel" in display.lower()
        assert "APPROVE" in display
        assert "REJECT" in display
