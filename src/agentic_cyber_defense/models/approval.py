"""
Approval data models for human-in-the-loop workflows.

Implements LangGraph interrupt pattern for Crown Jewel and high-blast-radius
actions that require human oversight before execution.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    """Status of an approval request."""
    PENDING = "pending"           # Waiting for human review
    APPROVED = "approved"         # Approved by human
    REJECTED = "rejected"         # Rejected by human
    EXPIRED = "expired"           # Request timed out
    CANCELLED = "cancelled"       # Cancelled before decision
    AUTO_APPROVED = "auto_approved"  # Auto-approved by policy


class ApprovalRequest(BaseModel):
    """
    Request for human approval before high-impact actions.
    
    Used for LangGraph interrupt workflow when actions involve
    Crown Jewels or high blast radius operations.
    """
    
    # Core identification
    request_id: str = Field(..., description="Unique request identifier")
    
    # Context
    incident_id: str = Field(..., description="Related incident ID")
    action_type: str = Field(..., description="Type of action requiring approval")
    action_id: str = Field(..., description="ID of the action awaiting approval")
    
    # Request details
    title: str = Field(..., description="Approval request title")
    description: str = Field(..., description="Detailed description of what needs approval")
    
    # Risk context
    risk_level: str = Field(default="high", description="Risk level: low/medium/high/critical")
    blast_radius: str = Field(default="unknown", description="Blast radius assessment")
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0, description="System confidence")
    
    # Affected resources
    affected_assets: List[str] = Field(default_factory=list, description="Assets that will be affected")
    crown_jewels_involved: bool = Field(default=False, description="Whether Crown Jewels involved")
    
    # Proposed action details
    proposed_action: Dict[str, Any] = Field(default_factory=dict, description="Details of proposed action")
    alternatives: List[Dict[str, Any]] = Field(default_factory=list, description="Alternative actions")
    
    # Timing
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When request was created")
    expires_at: Optional[datetime] = Field(None, description="When request expires")
    timeout_minutes: int = Field(default=30, ge=1, description="Minutes before timeout")
    
    # Assignment
    assigned_to: Optional[str] = Field(None, description="Specific person assigned to approve")
    escalation_contacts: List[str] = Field(default_factory=list, description="Escalation contacts")
    
    # Status
    status: ApprovalStatus = Field(default=ApprovalStatus.PENDING, description="Request status")
    
    # Metadata
    priority: str = Field(default="high", description="Request priority")
    tags: List[str] = Field(default_factory=list, description="Classification tags")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def is_pending(self) -> bool:
        """Check if approval is still pending."""
        return self.status == ApprovalStatus.PENDING
    
    def is_expired(self) -> bool:
        """Check if approval request has expired."""
        if self.expires_at is None:
            return False
        return datetime.utcnow() > self.expires_at
    
    def to_notification_text(self) -> str:
        """Generate notification text for alerting approvers."""
        lines = [
            f"🔔 **APPROVAL REQUIRED: {self.title}**",
            f"",
            f"**Risk Level:** {self.risk_level.upper()}",
            f"**Incident:** {self.incident_id}",
            f"**Confidence:** {self.confidence_score:.0%}",
            f"",
            f"**Description:**",
            f"{self.description}",
            f"",
            f"**Affected Assets:**"
        ]
        
        for asset in self.affected_assets[:5]:
            lines.append(f"  - {asset}")
        if len(self.affected_assets) > 5:
            lines.append(f"  - ... and {len(self.affected_assets) - 5} more")
        
        if self.crown_jewels_involved:
            lines.append("")
            lines.append("⚠️ **CROWN JEWEL ASSETS INVOLVED**")
        
        lines.append("")
        lines.append(f"⏰ **Expires:** {self.expires_at.isoformat() if self.expires_at else 'No expiry'}")
        
        return "\n".join(lines)


class Approval(BaseModel):
    """
    Records the decision on an approval request.
    """
    
    # Core identification
    approval_id: str = Field(..., description="Unique approval identifier")
    request_id: str = Field(..., description="Related request ID")
    
    # Decision
    status: ApprovalStatus = Field(..., description="Approval decision")
    decision_reason: str = Field(default="", description="Reason for decision")
    
    # Approver
    approved_by: str = Field(..., description="Who made the decision")
    approver_role: Optional[str] = Field(None, description="Role of approver")
    
    # Timing
    decided_at: datetime = Field(default_factory=datetime.utcnow, description="When decision was made")
    response_time_seconds: Optional[int] = Field(None, description="Time taken to respond")
    
    # Conditions
    conditions: List[str] = Field(default_factory=list, description="Conditions on approval")
    modifications: Dict[str, Any] = Field(default_factory=dict, description="Modifications to action")
    
    # Audit
    ip_address: Optional[str] = Field(None, description="IP address of approver")
    user_agent: Optional[str] = Field(None, description="User agent of approver")
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def is_approved(self) -> bool:
        """Check if approval was granted."""
        return self.status in [ApprovalStatus.APPROVED, ApprovalStatus.AUTO_APPROVED]
    
    def has_conditions(self) -> bool:
        """Check if approval has conditions."""
        return len(self.conditions) > 0 or len(self.modifications) > 0
    
    def to_audit_dict(self) -> Dict[str, Any]:
        """Return dictionary for audit logging."""
        return {
            "approval_id": self.approval_id,
            "request_id": self.request_id,
            "status": self.status.value,
            "decision_reason": self.decision_reason,
            "approved_by": self.approved_by,
            "approver_role": self.approver_role,
            "decided_at": self.decided_at.isoformat(),
            "response_time_seconds": self.response_time_seconds,
            "conditions": self.conditions,
            "has_modifications": len(self.modifications) > 0,
            "ip_address": self.ip_address
        }

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "approval_id": "apr-2024-001",
                "request_id": "req-2024-001",
                "status": "approved",
                "decision_reason": "Confirmed threat requires immediate isolation",
                "approved_by": "security-analyst@example.com",
                "approver_role": "Security Analyst",
                "decided_at": "2024-01-15T10:30:00Z",
                "response_time_seconds": 120,
                "conditions": ["Notify infrastructure team after isolation"]
            }
        }


class ActionDecision(str, Enum):
    """Decision for a single action in an approval response."""
    APPROVE = "approve"
    REJECT = "reject"
    MODIFY = "modify"


class ActionApprovalDecision(BaseModel):
    """
    Decision for a single isolation action.
    
    Used in the resume payload when responding to an interrupt.
    """
    action_id: str = Field(..., description="ID of the action being decided on")
    decision: ActionDecision = Field(..., description="Approval decision")
    reason: str = Field(default="", description="Reason for the decision")
    modifications: Dict[str, Any] = Field(
        default_factory=dict, 
        description="Modifications to apply if decision is MODIFY"
    )


class InterruptPayload(BaseModel):
    """
    Structured payload for LangGraph interrupt when human approval is required.
    
    This is passed to `interrupt()` and displayed to the approver to provide
    context for their decision.
    """
    
    # Identification
    interrupt_id: str = Field(..., description="Unique interrupt identifier")
    incident_id: str = Field(..., description="Related incident ID")
    run_id: str = Field(..., description="Pipeline run ID")
    
    # Incident summary
    incident_summary: Dict[str, Any] = Field(
        default_factory=dict,
        description="Summary of the incident (type, severity, timeline)"
    )
    
    # Attack information
    attack_summary: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Detected attacks with MITRE ATT&CK mapping"
    )
    
    # Attack graph highlights
    attack_graph_highlights: Dict[str, Any] = Field(
        default_factory=dict,
        description="Key attack graph metrics (blast radius, critical paths, compromised assets)"
    )
    
    # Proposed isolation actions
    proposed_actions: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Isolation actions requiring approval"
    )
    
    # Mitigation plan
    mitigation_plan: Dict[str, Any] = Field(
        default_factory=dict,
        description="Generated mitigation plan"
    )
    
    # Risk assessment
    risk_assessment: Dict[str, Any] = Field(
        default_factory=dict,
        description="Risk metrics (blast radius %, crown jewel count, confidence)"
    )
    
    # Timing
    created_at: datetime = Field(default_factory=datetime.utcnow)
    timeout_minutes: int = Field(default=30, ge=1, description="Minutes before auto-escalation")
    
    # Escalation
    escalation_contacts: List[str] = Field(default_factory=list, description="Contacts if timeout")
    escalation_policy: str = Field(default="notify_manager", description="What to do on timeout")
    
    def to_display_text(self) -> str:
        """Generate human-readable display text for approvers."""
        lines = [
            "=" * 60,
            "⚠️  APPROVAL REQUIRED: Security Incident Response",
            "-" * 60,
            f"Incident: {self.incident_id}",
            f"Run ID: {self.run_id}",
            "",
        ]
        
        # Add incident summary
        if self.incident_summary:
            lines.append("📋 INCIDENT SUMMARY:")
            lines.append(f"  Type: {self.incident_summary.get('type', 'Unknown')}")
            lines.append(f"  Priority: {self.incident_summary.get('priority', 'Unknown')}")
            lines.append(f"  Detected: {self.incident_summary.get('detected_at', 'Unknown')}")
            lines.append("")
        
        # Add attack info
        if self.attack_summary:
            lines.append("🎯 DETECTED ATTACKS:")
            for attack in self.attack_summary[:3]:
                lines.append(f"  - {attack.get('tactic', 'Unknown')} ({attack.get('severity', 'Unknown')})")
            lines.append("")
        
        # Add risk assessment
        if self.risk_assessment:
            lines.append("⚡ RISK ASSESSMENT:")
            lines.append(f"  Blast Radius: {self.risk_assessment.get('blast_radius_percent', 0):.0%}")
            lines.append(f"  Crown Jewels at Risk: {self.risk_assessment.get('crown_jewels_at_risk', 0)}")
            lines.append(f"  Confidence: {self.risk_assessment.get('confidence', 0):.0%}")
            lines.append("")
        
        # Add proposed actions
        if self.proposed_actions:
            lines.append("🛡️ PROPOSED ISOLATION ACTIONS:")
            for action in self.proposed_actions:
                cj_marker = " ⚠️ CROWN JEWEL" if action.get('is_crown_jewel') else ""
                lines.append(f"  [{action.get('action_id', 'Unknown')}] {action.get('target', 'Unknown')}{cj_marker}")
                lines.append(f"    Method: {action.get('method', 'Unknown')}")
            lines.append("")
        
        lines.append("-" * 60)
        lines.append("Actions: [APPROVE] [REJECT] [MODIFY]")
        lines.append("=" * 60)
        
        return "\n".join(lines)


class ApprovalResumePayload(BaseModel):
    """
    Resume payload for LangGraph Command(resume=...) when resuming after interrupt.
    
    Contains approval decisions for each pending action.
    """
    
    # Approver info
    approver: str = Field(..., description="Who made the approval decision (email/username)")
    approver_role: Optional[str] = Field(None, description="Role of the approver")
    
    # Decisions per action
    decisions: List[ActionApprovalDecision] = Field(
        ..., 
        description="Decision for each pending action"
    )
    
    # Timing
    decided_at: datetime = Field(default_factory=datetime.utcnow)
    
    # Audit metadata
    ip_address: Optional[str] = Field(None, description="IP address of approver")
    user_agent: Optional[str] = Field(None, description="Browser/client user agent")
    
    # Comments
    overall_comment: str = Field(default="", description="Overall approval comment")
    
    def get_decision_for_action(self, action_id: str) -> Optional[ActionApprovalDecision]:
        """Get the decision for a specific action."""
        for decision in self.decisions:
            if decision.action_id == action_id:
                return decision
        return None
    
    def all_approved(self) -> bool:
        """Check if all actions were approved."""
        return all(d.decision == ActionDecision.APPROVE for d in self.decisions)
    
    def all_rejected(self) -> bool:
        """Check if all actions were rejected."""
        return all(d.decision == ActionDecision.REJECT for d in self.decisions)
