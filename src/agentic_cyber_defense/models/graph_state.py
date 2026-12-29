"""
LangGraph State model for the incident response pipeline.

This module defines the state that flows through the LangGraph nodes,
tracking all aspects of incident detection, analysis, and response.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any, Annotated
from pydantic import BaseModel, Field
from enum import Enum
import operator

from .security_event import SecurityEvent
from .alert import Alert
from .attack import Attack, Incident
from .asset import Asset, CriticalityTier
from .vulnerability import Vulnerability
from .attack_graph import AttackGraph
from .isolation import IsolationAction
from .mitigation import MitigationPlan
from .approval import ApprovalRequest, Approval
from .audit import AuditLog


class PipelinePhase(str, Enum):
    """Current phase of the incident response pipeline."""
    INGESTING = "ingesting"
    DETECTING = "detecting"
    BUILDING_GRAPH = "building_graph"
    PRIORITIZING = "prioritizing"
    PLANNING = "planning"
    GUARDRAIL_CHECK = "guardrail_check"
    AWAITING_APPROVAL = "awaiting_approval"
    ISOLATING = "isolating"
    NOTIFYING = "notifying"
    AUDITING = "auditing"
    COMPLETED = "completed"
    FAILED = "failed"


class GraphState(BaseModel):
    """
    State model for the LangGraph incident response pipeline.
    
    This state flows through all nodes in the pipeline, accumulating
    information as the incident is detected, analyzed, and responded to.
    
    Uses Pydantic for strict validation and serialization for checkpointing.
    """
    
    # Pipeline identification
    run_id: str = Field(default="", description="Unique run identifier")
    phase: PipelinePhase = Field(default=PipelinePhase.INGESTING, description="Current pipeline phase")
    
    # Configuration
    dry_run: bool = Field(default=False, description="Whether running in dry-run mode")
    confidence_threshold: float = Field(default=0.7, ge=0.0, le=1.0, description="Minimum confidence for actions")
    
    # Input events
    raw_events: List[Dict[str, Any]] = Field(default_factory=list, description="Raw input events")
    security_events: List[SecurityEvent] = Field(default_factory=list, description="Parsed security events")
    
    # Detection results
    alerts: List[Alert] = Field(default_factory=list, description="Generated alerts")
    attacks: List[Attack] = Field(default_factory=list, description="Detected attacks")
    incident: Optional[Incident] = Field(None, description="Created incident")
    
    # Asset analysis
    affected_assets: List[Asset] = Field(default_factory=list, description="Affected assets")
    vulnerabilities: List[Vulnerability] = Field(default_factory=list, description="Related vulnerabilities")
    
    # Attack graph
    attack_graph: Optional[AttackGraph] = Field(None, description="Built attack graph")
    
    # Prioritization
    crown_jewels: List[str] = Field(default_factory=list, description="Crown Jewel asset IDs")
    priority_order: List[str] = Field(default_factory=list, description="Assets in priority order")
    
    # Mitigation
    mitigation_plan: Optional[MitigationPlan] = Field(None, description="Generated mitigation plan")
    isolation_actions: List[IsolationAction] = Field(default_factory=list, description="Isolation actions")
    
    # Approval workflow
    pending_approvals: List[ApprovalRequest] = Field(default_factory=list, description="Pending approval requests")
    approvals: List[Approval] = Field(default_factory=list, description="Approval decisions")
    interrupt_payload: Optional[Dict[str, Any]] = Field(None, description="Stored interrupt payload for resume")
    
    # Notifications
    notifications_sent: List[Dict[str, Any]] = Field(default_factory=list, description="Sent notifications")
    
    # Audit trail
    audit_logs: List[AuditLog] = Field(default_factory=list, description="Audit log entries")
    
    # Guardrail tracking
    guardrail_checks: List[Dict[str, Any]] = Field(default_factory=list, description="Guardrail check results")
    policy_violations: List[str] = Field(default_factory=list, description="Policy violations detected")
    
    # Error handling
    errors: List[Dict[str, Any]] = Field(default_factory=list, description="Errors encountered")
    warnings: List[str] = Field(default_factory=list, description="Warnings generated")
    
    # Timing
    started_at: datetime = Field(default_factory=datetime.utcnow, description="Pipeline start time")
    completed_at: Optional[datetime] = Field(None, description="Pipeline completion time")
    
    # Cost tracking
    total_tokens_used: int = Field(default=0, ge=0, description="Total LLM tokens used")
    total_cost_usd: float = Field(default=0.0, ge=0.0, description="Total cost in USD")
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def add_event(self, event: SecurityEvent) -> 'GraphState':
        """Add a security event to the state."""
        return self.model_copy(update={
            "security_events": self.security_events + [event]
        })
    
    def add_alert(self, alert: Alert) -> 'GraphState':
        """Add an alert to the state."""
        return self.model_copy(update={
            "alerts": self.alerts + [alert]
        })
    
    def add_attack(self, attack: Attack) -> 'GraphState':
        """Add a detected attack to the state."""
        return self.model_copy(update={
            "attacks": self.attacks + [attack]
        })
    
    def add_audit_log(self, log: AuditLog) -> 'GraphState':
        """Add an audit log entry."""
        return self.model_copy(update={
            "audit_logs": self.audit_logs + [log]
        })
    
    def add_error(self, error: str, details: Dict[str, Any] = None) -> 'GraphState':
        """Record an error."""
        error_entry = {
            "error": error,
            "timestamp": datetime.utcnow().isoformat(),
            "phase": self.phase.value,
            "details": details or {}
        }
        return self.model_copy(update={
            "errors": self.errors + [error_entry]
        })
    
    def transition_to(self, phase: PipelinePhase) -> 'GraphState':
        """Transition to a new pipeline phase."""
        return self.model_copy(update={"phase": phase})
    
    def mark_completed(self) -> 'GraphState':
        """Mark pipeline as completed."""
        return self.model_copy(update={
            "phase": PipelinePhase.COMPLETED,
            "completed_at": datetime.utcnow()
        })
    
    def mark_failed(self, error: str) -> 'GraphState':
        """Mark pipeline as failed with error."""
        updated = self.add_error(error)
        return updated.model_copy(update={
            "phase": PipelinePhase.FAILED,
            "completed_at": datetime.utcnow()
        })
    
    def requires_approval(self) -> bool:
        """Check if current state requires human approval."""
        # Crown Jewels involved
        if self.crown_jewels:
            for action in self.isolation_actions:
                if action.target_asset_id in self.crown_jewels:
                    if action.status.value == "pending":
                        return True
        
        # High blast radius
        if self.attack_graph and self.attack_graph.blast_radius_score > 0.7:
            return True
        
        # Low confidence
        for attack in self.attacks:
            if attack.confidence_score < self.confidence_threshold:
                return True
        
        return len(self.pending_approvals) > 0
    
    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of current state."""
        return {
            "run_id": self.run_id,
            "phase": self.phase.value,
            "dry_run": self.dry_run,
            "events_processed": len(self.security_events),
            "alerts_created": len(self.alerts),
            "attacks_detected": len(self.attacks),
            "affected_assets": len(self.affected_assets),
            "crown_jewels": len(self.crown_jewels),
            "isolation_actions": len(self.isolation_actions),
            "pending_approvals": len(self.pending_approvals),
            "errors": len(self.errors),
            "total_cost_usd": self.total_cost_usd
        }
    
    def to_checkpoint(self) -> Dict[str, Any]:
        """
        Serialize state for checkpointing.
        
        Used with DynamoDB or Postgres checkpointer for state persistence.
        """
        return self.model_dump(mode='json')
    
    @classmethod
    def from_checkpoint(cls, data: Dict[str, Any]) -> 'GraphState':
        """Restore state from checkpoint."""
        return cls.model_validate(data)


# Type alias for LangGraph state annotation
# This allows using `add` for list accumulation in graph state
def add_messages(left: List, right: List) -> List:
    """Combine lists by appending right to left."""
    return left + right


class AnnotatedGraphState(GraphState):
    """
    Graph state with LangGraph annotations for state updates.
    
    Uses operator.add for automatic list accumulation.
    """
    # Override list fields with Annotated types for LangGraph
    security_events: Annotated[List[SecurityEvent], operator.add] = Field(default_factory=list)
    alerts: Annotated[List[Alert], operator.add] = Field(default_factory=list)
    attacks: Annotated[List[Attack], operator.add] = Field(default_factory=list)
    audit_logs: Annotated[List[AuditLog], operator.add] = Field(default_factory=list)
    errors: Annotated[List[Dict[str, Any]], operator.add] = Field(default_factory=list)
    warnings: Annotated[List[str], operator.add] = Field(default_factory=list)
