"""
Isolation Action data models for network isolation operations.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class IsolationMethod(str, Enum):
    """Methods for isolating devices from the network."""
    SECURITY_GROUP = "security_group"       # Swap to quarantine security group
    NACL = "nacl"                           # Apply Network ACL rules
    SSM_FIREWALL = "ssm_firewall"           # Use SSM to configure host firewall
    ENI_DETACH = "eni_detach"               # Detach network interface
    ROUTE_TABLE = "route_table"             # Modify route table
    VPC_ENDPOINT = "vpc_endpoint"           # Remove VPC endpoint access
    COMBINED = "combined"                    # Multiple methods


class IsolationStatus(str, Enum):
    """Status of an isolation action."""
    PENDING = "pending"               # Waiting to execute
    PENDING_APPROVAL = "pending_approval"  # Waiting for human approval
    APPROVED = "approved"             # Approved, ready to execute
    REJECTED = "rejected"             # Rejected by approver
    EXECUTING = "executing"           # Currently executing
    COMPLETED = "completed"           # Successfully isolated
    FAILED = "failed"                 # Isolation failed
    ROLLED_BACK = "rolled_back"       # Isolation was reversed
    DRY_RUN = "dry_run"              # Dry run mode - not actually executed


class IsolationAction(BaseModel):
    """
    Represents a network isolation action for an asset.
    
    Isolation actions support dry-run mode, rollback capability,
    and audit logging for compliance.
    """
    
    # Core identification
    action_id: str = Field(..., description="Unique action identifier")
    incident_id: str = Field(..., description="Related incident ID")
    
    # Target
    target_asset_id: str = Field(..., description="Asset to isolate")
    target_asset_name: Optional[str] = Field(None, description="Asset name for logging")
    target_asset_type: str = Field(default="ec2", description="Asset type (ec2, secrets_manager, iam_role, etc.)")
    
    # Configuration
    method: IsolationMethod = Field(..., description="Isolation method to use")
    status: IsolationStatus = Field(default=IsolationStatus.PENDING, description="Action status")
    
    # Flags
    is_dry_run: bool = Field(default=False, description="Whether this is a dry run")
    requires_approval: bool = Field(default=False, description="Whether action needs approval")
    is_crown_jewel: bool = Field(default=False, description="Whether target is Crown Jewel")
    
    # AWS resource details
    original_security_groups: List[str] = Field(default_factory=list, description="Original SG IDs for rollback")
    quarantine_security_group: Optional[str] = Field(None, description="Quarantine SG to apply")
    original_nacl_rules: List[Dict[str, Any]] = Field(default_factory=list, description="Original NACL rules")
    
    # Approval tracking
    approval_id: Optional[str] = Field(None, description="Related approval ID")
    approved_by: Optional[str] = Field(None, description="Who approved the action")
    approval_timestamp: Optional[datetime] = Field(None, description="When approved")
    
    # Execution details
    executed_at: Optional[datetime] = Field(None, description="When action was executed")
    execution_duration_ms: Optional[int] = Field(None, description="Execution time in milliseconds")
    
    # Rollback
    is_rollback: bool = Field(default=False, description="Whether this is a rollback action")
    rollback_of: Optional[str] = Field(None, description="Action ID this rolls back")
    can_rollback: bool = Field(default=True, description="Whether rollback is possible")
    rolled_back_at: Optional[datetime] = Field(None, description="When rolled back")
    
    # Result
    success: bool = Field(default=False, description="Whether action succeeded")
    error_message: Optional[str] = Field(None, description="Error message if failed")
    result_details: Dict[str, Any] = Field(default_factory=dict, description="Execution result details")
    
    # Policy compliance
    policy_checks_passed: List[str] = Field(default_factory=list, description="Passed policy checks")
    policy_checks_failed: List[str] = Field(default_factory=list, description="Failed policy checks")
    
    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When action was created")
    updated_at: datetime = Field(default_factory=datetime.utcnow, description="Last update time")
    
    # Metadata
    reason: str = Field(default="", description="Reason for isolation")
    tags: List[str] = Field(default_factory=list, description="Classification tags")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def requires_human_approval(self) -> bool:
        """
        Determine if action requires human approval.
        
        Returns True if:
        - Target is a Crown Jewel asset
        - Action is flagged as requiring approval
        - Policy checks failed
        """
        if self.is_crown_jewel:
            return True
        if self.requires_approval:
            return True
        if self.policy_checks_failed:
            return True
        return False
    
    def can_execute(self) -> bool:
        """Check if action can be executed."""
        if self.status in [IsolationStatus.COMPLETED, IsolationStatus.FAILED, IsolationStatus.ROLLED_BACK]:
            return False
        if self.requires_human_approval() and self.status != IsolationStatus.APPROVED:
            return False
        return True
    
    def mark_completed(self, result: Dict[str, Any] = None) -> 'IsolationAction':
        """Mark action as completed with optional result details."""
        return self.model_copy(update={
            "status": IsolationStatus.COMPLETED,
            "success": True,
            "executed_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
            "result_details": result or {}
        })
    
    def mark_failed(self, error: str) -> 'IsolationAction':
        """Mark action as failed with error message."""
        return self.model_copy(update={
            "status": IsolationStatus.FAILED,
            "success": False,
            "error_message": error,
            "updated_at": datetime.utcnow()
        })
    
    def create_rollback_action(self) -> 'IsolationAction':
        """
        Create a rollback action to reverse this isolation.
        
        Returns:
            New IsolationAction configured to undo this action
        """
        return IsolationAction(
            action_id=f"{self.action_id}-rollback",
            incident_id=self.incident_id,
            target_asset_id=self.target_asset_id,
            target_asset_name=self.target_asset_name,
            method=self.method,
            status=IsolationStatus.PENDING,
            is_rollback=True,
            rollback_of=self.action_id,
            original_security_groups=self.original_security_groups,
            quarantine_security_group=self.quarantine_security_group,
            reason=f"Rollback of isolation action {self.action_id}",
            metadata={"original_action": self.action_id}
        )
    
    def to_audit_dict(self) -> Dict[str, Any]:
        """Return dictionary suitable for audit logging."""
        return {
            "action_id": self.action_id,
            "incident_id": self.incident_id,
            "target_asset_id": self.target_asset_id,
            "method": self.method.value,
            "status": self.status.value,
            "is_dry_run": self.is_dry_run,
            "is_crown_jewel": self.is_crown_jewel,
            "requires_approval": self.requires_approval,
            "approved_by": self.approved_by,
            "success": self.success,
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat(),
            "executed_at": self.executed_at.isoformat() if self.executed_at else None,
            "reason": self.reason
        }

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "action_id": "iso-2024-001",
                "incident_id": "INC-2024-0001",
                "target_asset_id": "i-0123456789abcdef0",
                "target_asset_name": "prod-web-server-001",
                "method": "security_group",
                "status": "pending_approval",
                "is_crown_jewel": True,
                "requires_approval": True,
                "original_security_groups": ["sg-prod-web"],
                "quarantine_security_group": "sg-quarantine",
                "reason": "Compromised by external attacker"
            }
        }
