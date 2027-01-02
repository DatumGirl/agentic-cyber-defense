"""
Attack and Incident data models with MITRE ATT&CK mapping.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class MitreAttackTactic(str, Enum):
    """
    MITRE ATT&CK Enterprise Tactics (v19+).
    
    Note: In ATT&CK v19 (April 2026), Defense Evasion (TA0005) was retired
    and split into two tactics:
    - Stealth (TA0005) - hiding and blending in with legitimate activity
    - Defense Impairment (TA0112) - breaking or disabling security controls
    """
    RECONNAISSANCE = "TA0043"
    RESOURCE_DEVELOPMENT = "TA0042"
    INITIAL_ACCESS = "TA0001"
    EXECUTION = "TA0002"
    PERSISTENCE = "TA0003"
    PRIVILEGE_ESCALATION = "TA0004"
    STEALTH = "TA0005"  # Renamed from DEFENSE_EVASION in ATT&CK v19
    DEFENSE_IMPAIRMENT = "TA0112"  # New in ATT&CK v19
    CREDENTIAL_ACCESS = "TA0006"
    DISCOVERY = "TA0007"
    LATERAL_MOVEMENT = "TA0008"
    COLLECTION = "TA0009"
    COMMAND_AND_CONTROL = "TA0011"
    EXFILTRATION = "TA0010"
    IMPACT = "TA0040"


class MitreAttackTechnique(BaseModel):
    """
    Represents a MITRE ATT&CK technique with confidence scoring.
    """
    technique_id: str = Field(..., description="MITRE technique ID (e.g., T1548)")
    technique_name: str = Field(..., description="Human-readable technique name")
    tactic: MitreAttackTactic = Field(..., description="Parent tactic")
    sub_technique_id: Optional[str] = Field(None, description="Sub-technique ID if applicable")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="Classification confidence")
    evidence: List[str] = Field(default_factory=list, description="Evidence supporting this classification")
    
    @property
    def full_id(self) -> str:
        """Return full technique ID including sub-technique."""
        if self.sub_technique_id:
            return f"{self.technique_id}.{self.sub_technique_id}"
        return self.technique_id


class Attack(BaseModel):
    """
    Represents a detected attack with full MITRE ATT&CK mapping.
    
    An attack may involve multiple tactics and techniques, representing
    a cohesive threat actor operation or campaign.
    """
    
    # Core identification
    attack_id: str = Field(..., description="Unique attack identifier")
    
    # Classification
    attack_type: str = Field(..., description="High-level attack classification")
    attack_name: str = Field(default="", description="Named attack or campaign if identified")
    
    # MITRE ATT&CK mapping
    primary_tactic: MitreAttackTactic = Field(..., description="Primary MITRE tactic")
    tactics: List[MitreAttackTactic] = Field(default_factory=list, description="All identified tactics")
    techniques: List[MitreAttackTechnique] = Field(default_factory=list, description="Identified techniques")
    
    # Confidence and scoring
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0, description="Overall classification confidence")
    severity_score: float = Field(default=5.0, ge=0.0, le=10.0, description="Attack severity (0-10)")
    
    # Timing
    first_seen: datetime = Field(default_factory=datetime.utcnow, description="When attack was first detected")
    last_seen: datetime = Field(default_factory=datetime.utcnow, description="Most recent activity")
    
    # Attribution
    threat_actor: Optional[str] = Field(None, description="Attributed threat actor or group")
    campaign: Optional[str] = Field(None, description="Related campaign name")
    
    # Evidence
    indicators: List[str] = Field(default_factory=list, description="Indicators of compromise")
    source_events: List[str] = Field(default_factory=list, description="Source event IDs")
    
    # Impact assessment
    affected_asset_count: int = Field(default=0, ge=0, description="Number of affected assets")
    data_at_risk: bool = Field(default=False, description="Whether sensitive data is at risk")
    
    def get_severity_label(self) -> str:
        """Return human-readable severity label."""
        if self.severity_score >= 9.0:
            return "critical"
        elif self.severity_score >= 7.0:
            return "high"
        elif self.severity_score >= 4.0:
            return "medium"
        elif self.severity_score >= 1.0:
            return "low"
        return "info"
    
    def get_tactic_names(self) -> List[str]:
        """Return human-readable tactic names."""
        tactic_names = {
            MitreAttackTactic.RECONNAISSANCE: "Reconnaissance",
            MitreAttackTactic.RESOURCE_DEVELOPMENT: "Resource Development",
            MitreAttackTactic.INITIAL_ACCESS: "Initial Access",
            MitreAttackTactic.EXECUTION: "Execution",
            MitreAttackTactic.PERSISTENCE: "Persistence",
            MitreAttackTactic.PRIVILEGE_ESCALATION: "Privilege Escalation",
            MitreAttackTactic.STEALTH: "Stealth",  # Renamed from Defense Evasion in v19
            MitreAttackTactic.DEFENSE_IMPAIRMENT: "Defense Impairment",  # New in v19
            MitreAttackTactic.CREDENTIAL_ACCESS: "Credential Access",
            MitreAttackTactic.DISCOVERY: "Discovery",
            MitreAttackTactic.LATERAL_MOVEMENT: "Lateral Movement",
            MitreAttackTactic.COLLECTION: "Collection",
            MitreAttackTactic.COMMAND_AND_CONTROL: "Command and Control",
            MitreAttackTactic.EXFILTRATION: "Exfiltration",
            MitreAttackTactic.IMPACT: "Impact",
        }
        return [tactic_names.get(t, t.value) for t in self.tactics]


class Incident(BaseModel):
    """
    Represents a security incident composed of one or more attacks.
    
    Incidents are the top-level organizational unit for response,
    potentially spanning multiple attacks, assets, and response actions.
    """
    
    # Core identification
    incident_id: str = Field(..., description="Unique incident identifier")
    
    # Status
    status: str = Field(default="open", description="Incident status: open/investigating/contained/resolved/closed")
    priority: str = Field(default="medium", description="Incident priority: critical/high/medium/low")
    
    # Classification
    incident_type: str = Field(..., description="Type of incident")
    title: str = Field(..., description="Incident title")
    summary: str = Field(default="", description="Incident summary")
    
    # Timing
    detected_at: datetime = Field(default_factory=datetime.utcnow, description="When incident was detected")
    acknowledged_at: Optional[datetime] = Field(None, description="When incident was acknowledged")
    contained_at: Optional[datetime] = Field(None, description="When incident was contained")
    resolved_at: Optional[datetime] = Field(None, description="When incident was resolved")
    
    # Related entities
    attack_ids: List[str] = Field(default_factory=list, description="Related attack IDs")
    alert_ids: List[str] = Field(default_factory=list, description="Related alert IDs")
    affected_assets: List[str] = Field(default_factory=list, description="Affected asset IDs")
    
    # Response
    responders: List[str] = Field(default_factory=list, description="Assigned responders")
    actions_taken: List[str] = Field(default_factory=list, description="Response actions taken")
    
    # Impact
    business_impact: str = Field(default="unknown", description="Business impact assessment")
    data_breach: bool = Field(default=False, description="Whether data breach occurred")
    
    # Flags
    crown_jewel_involved: bool = Field(default=False, description="Whether Crown Jewel assets involved")
    requires_executive_notification: bool = Field(default=False, description="Whether executive notification needed")
    
    def calculate_response_time(self) -> Optional[float]:
        """Calculate time from detection to containment in minutes."""
        if self.contained_at and self.detected_at:
            delta = self.contained_at - self.detected_at
            return delta.total_seconds() / 60
        return None
    
    def is_active(self) -> bool:
        """Check if incident is still active."""
        return self.status in ["open", "investigating"]

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "incident_id": "INC-2024-0001",
                "status": "investigating",
                "priority": "high",
                "incident_type": "data_exfiltration",
                "title": "Suspected Data Exfiltration from Production Database",
                "summary": "Unusual outbound traffic detected from prod-db-001",
                "attack_ids": ["ATK-001"],
                "affected_assets": ["prod-db-001", "app-server-002"],
                "crown_jewel_involved": True
            }
        }
