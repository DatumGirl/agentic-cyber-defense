"""
Audit Log data models for compliance and tracking.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
import hashlib
import json


class AuditAction(str, Enum):
    """Types of auditable actions."""
    # Event processing
    EVENT_INGESTED = "event_ingested"
    EVENT_CLASSIFIED = "event_classified"
    
    # Detection
    ATTACK_DETECTED = "attack_detected"
    ALERT_CREATED = "alert_created"
    INCIDENT_CREATED = "incident_created"
    
    # Analysis
    ATTACK_GRAPH_BUILT = "attack_graph_built"
    ASSETS_PRIORITIZED = "assets_prioritized"
    CROWN_JEWEL_IDENTIFIED = "crown_jewel_identified"
    
    # Planning
    MITIGATION_PLAN_CREATED = "mitigation_plan_created"
    MITIGATION_STEP_COMPLETED = "mitigation_step_completed"
    
    # Approval workflow
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_EXPIRED = "approval_expired"
    
    # Isolation
    ISOLATION_INITIATED = "isolation_initiated"
    ISOLATION_COMPLETED = "isolation_completed"
    ISOLATION_FAILED = "isolation_failed"
    ISOLATION_ROLLED_BACK = "isolation_rolled_back"
    
    # Notification
    NOTIFICATION_SENT = "notification_sent"
    ESCALATION_TRIGGERED = "escalation_triggered"
    
    # LLM operations
    LLM_QUERY_SENT = "llm_query_sent"
    LLM_RESPONSE_RECEIVED = "llm_response_received"
    
    # Policy
    POLICY_CHECK_PASSED = "policy_check_passed"
    POLICY_CHECK_FAILED = "policy_check_failed"
    GUARDRAIL_TRIGGERED = "guardrail_triggered"
    
    # System
    STATE_CHECKPOINT = "state_checkpoint"
    SYSTEM_ERROR = "system_error"
    RATE_LIMIT_HIT = "rate_limit_hit"


class AuditLog(BaseModel):
    """
    Immutable audit log entry for compliance and investigation.
    
    All significant actions in the system create audit logs,
    providing a full trail for forensics and compliance.
    """
    
    # Core identification
    log_id: str = Field(..., description="Unique log entry identifier")
    
    # Action details
    action: AuditAction = Field(..., description="Type of action")
    action_description: str = Field(default="", description="Human-readable description")
    
    # Context
    incident_id: Optional[str] = Field(None, description="Related incident ID")
    alert_id: Optional[str] = Field(None, description="Related alert ID")
    asset_id: Optional[str] = Field(None, description="Related asset ID")
    
    # Actor
    actor_type: str = Field(default="system", description="Type of actor: system/human/llm")
    actor_id: Optional[str] = Field(None, description="Actor identifier")
    actor_name: Optional[str] = Field(None, description="Actor display name")
    
    # Input/Output
    input_summary: Optional[str] = Field(None, description="Summary of input data")
    output_summary: Optional[str] = Field(None, description="Summary of output data")
    
    # Full data (for detailed audit)
    input_data: Optional[Dict[str, Any]] = Field(None, description="Full input data")
    output_data: Optional[Dict[str, Any]] = Field(None, description="Full output data")
    
    # Status
    success: bool = Field(default=True, description="Whether action succeeded")
    error_message: Optional[str] = Field(None, description="Error message if failed")
    
    # Timing
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="When action occurred")
    duration_ms: Optional[int] = Field(None, description="Duration in milliseconds")
    
    # LLM specific fields
    model_used: Optional[str] = Field(None, description="LLM model if applicable")
    tokens_used: Optional[int] = Field(None, description="Tokens consumed if applicable")
    cost_usd: Optional[float] = Field(None, description="Cost in USD if applicable")
    
    # Security
    ip_address: Optional[str] = Field(None, description="IP address if human actor")
    session_id: Optional[str] = Field(None, description="Session identifier")
    
    # Integrity
    previous_log_hash: Optional[str] = Field(None, description="Hash of previous log entry")
    log_hash: Optional[str] = Field(None, description="Hash of this log entry")
    
    # Metadata
    tags: List[str] = Field(default_factory=list, description="Classification tags")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def calculate_hash(self, previous_hash: str = "") -> str:
        """
        Calculate integrity hash for log entry.
        
        Uses SHA-256 to hash key fields for chain integrity.
        """
        hash_data = {
            "log_id": self.log_id,
            "action": self.action.value,
            "timestamp": self.timestamp.isoformat(),
            "actor_id": self.actor_id,
            "incident_id": self.incident_id,
            "success": self.success,
            "previous_hash": previous_hash
        }
        
        hash_string = json.dumps(hash_data, sort_keys=True)
        return hashlib.sha256(hash_string.encode()).hexdigest()
    
    def with_hash(self, previous_hash: str = "") -> 'AuditLog':
        """Return copy with hash calculated."""
        log_hash = self.calculate_hash(previous_hash)
        return self.model_copy(update={
            "previous_log_hash": previous_hash if previous_hash else None,
            "log_hash": log_hash
        })
    
    def to_structured_log(self) -> Dict[str, Any]:
        """
        Return structured log format for log aggregation systems.
        """
        return {
            "timestamp": self.timestamp.isoformat(),
            "level": "ERROR" if not self.success else "INFO",
            "action": self.action.value,
            "log_id": self.log_id,
            "incident_id": self.incident_id,
            "actor": {
                "type": self.actor_type,
                "id": self.actor_id,
                "name": self.actor_name
            },
            "details": {
                "description": self.action_description,
                "success": self.success,
                "error": self.error_message,
                "duration_ms": self.duration_ms
            },
            "llm": {
                "model": self.model_used,
                "tokens": self.tokens_used,
                "cost_usd": self.cost_usd
            } if self.model_used else None,
            "metadata": self.metadata,
            "hash": self.log_hash
        }
    
    @classmethod
    def create_event_log(
        cls,
        action: AuditAction,
        description: str,
        incident_id: Optional[str] = None,
        actor_type: str = "system",
        actor_id: Optional[str] = None,
        success: bool = True,
        **kwargs
    ) -> 'AuditLog':
        """
        Factory method to create audit log entries.
        """
        import uuid
        
        return cls(
            log_id=f"audit-{uuid.uuid4().hex[:12]}",
            action=action,
            action_description=description,
            incident_id=incident_id,
            actor_type=actor_type,
            actor_id=actor_id,
            success=success,
            timestamp=datetime.utcnow(),
            **kwargs
        )

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "log_id": "audit-abc123def456",
                "action": "isolation_completed",
                "action_description": "Successfully isolated web server from network",
                "incident_id": "INC-2024-0001",
                "asset_id": "i-0123456789abcdef0",
                "actor_type": "system",
                "actor_id": "incident-response-agent",
                "success": True,
                "timestamp": "2024-01-15T10:35:00Z",
                "duration_ms": 1500
            }
        }
