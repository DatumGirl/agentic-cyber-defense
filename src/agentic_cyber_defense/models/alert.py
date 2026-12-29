"""
Alert data models for incident tracking and notification.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class AlertStatus(str, Enum):
    """Status of an alert in the incident response pipeline."""
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    PENDING_APPROVAL = "pending_approval"
    MITIGATING = "mitigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ESCALATED = "escalated"


class Alert(BaseModel):
    """
    Represents an alert generated from one or more security events.
    
    Alerts are the primary unit of work in the incident response system,
    tracking the full lifecycle from detection through resolution.
    """
    
    # Core identification
    alert_id: str = Field(..., description="Unique identifier for the alert")
    incident_id: Optional[str] = Field(None, description="Parent incident ID if correlated")
    
    # Timing
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When alert was created")
    updated_at: datetime = Field(default_factory=datetime.utcnow, description="Last update time")
    
    # Status tracking
    status: AlertStatus = Field(default=AlertStatus.NEW, description="Current alert status")
    
    # Classification
    title: str = Field(..., description="Brief alert title")
    description: str = Field(default="", description="Detailed alert description")
    severity: str = Field(default="medium", description="Alert severity level")
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0, description="Classification confidence")
    
    # Source events
    source_event_ids: List[str] = Field(default_factory=list, description="IDs of source security events")
    event_count: int = Field(default=1, ge=1, description="Number of correlated events")
    
    # MITRE ATT&CK mapping
    mitre_tactics: List[str] = Field(default_factory=list, description="MITRE ATT&CK tactics")
    mitre_techniques: List[str] = Field(default_factory=list, description="MITRE ATT&CK techniques")
    
    # Affected resources
    affected_assets: List[str] = Field(default_factory=list, description="IDs of affected assets")
    affected_accounts: List[str] = Field(default_factory=list, description="Affected AWS accounts")
    affected_regions: List[str] = Field(default_factory=list, description="Affected AWS regions")
    
    # Response tracking
    assigned_to: Optional[str] = Field(None, description="Assignee for investigation")
    response_actions: List[str] = Field(default_factory=list, description="Actions taken")
    
    # Metadata
    tags: List[str] = Field(default_factory=list, description="Classification tags")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    # Flags
    requires_approval: bool = Field(default=False, description="Whether actions need human approval")
    is_crown_jewel: bool = Field(default=False, description="Whether alert involves Crown Jewel assets")
    blast_radius: str = Field(default="low", description="Potential blast radius: low/medium/high/critical")
    
    def escalate(self) -> 'Alert':
        """Mark alert as escalated and return updated instance."""
        return self.model_copy(update={
            "status": AlertStatus.ESCALATED,
            "updated_at": datetime.utcnow()
        })
    
    def resolve(self, resolution: str = "mitigated") -> 'Alert':
        """Mark alert as resolved with given resolution type."""
        return self.model_copy(update={
            "status": AlertStatus.RESOLVED,
            "updated_at": datetime.utcnow(),
            "metadata": {**self.metadata, "resolution": resolution}
        })
    
    def requires_human_review(self) -> bool:
        """
        Determine if alert requires human review before action.
        
        Returns True if:
        - Alert involves Crown Jewel assets
        - Blast radius is high or critical
        - Confidence score is below threshold
        """
        if self.is_crown_jewel:
            return True
        if self.blast_radius in ["high", "critical"]:
            return True
        if self.confidence_score < 0.7:
            return True
        return False

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "alert_id": "alert-2024-001",
                "title": "Potential Data Exfiltration Detected",
                "description": "Unusual outbound data transfer from production database",
                "severity": "high",
                "confidence_score": 0.87,
                "mitre_tactics": ["TA0010"],
                "mitre_techniques": ["T1048"],
                "affected_assets": ["db-prod-001"],
                "is_crown_jewel": True,
                "blast_radius": "high"
            }
        }
