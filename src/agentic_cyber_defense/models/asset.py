"""
Asset and Device data models with criticality tiering.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class CriticalityTier(str, Enum):
    """
    Asset criticality tiers for prioritization.
    
    Crown Jewels are the most critical assets requiring human approval
    before any isolation or modification actions.
    """
    CROWN_JEWEL = "crown_jewel"      # Critical business assets, requires human approval
    HIGH = "high"                     # Important but not critical
    MEDIUM = "medium"                 # Standard production assets
    LOW = "low"                       # Development/test assets
    UNKNOWN = "unknown"               # Unclassified assets


class AssetType(str, Enum):
    """Types of assets in the inventory."""
    EC2_INSTANCE = "ec2_instance"
    RDS_INSTANCE = "rds_instance"
    LAMBDA_FUNCTION = "lambda_function"
    ECS_SERVICE = "ecs_service"
    EKS_POD = "eks_pod"
    S3_BUCKET = "s3_bucket"
    IAM_ROLE = "iam_role"
    IAM_USER = "iam_user"
    LOAD_BALANCER = "load_balancer"
    API_GATEWAY = "api_gateway"
    SECRETS_MANAGER = "secrets_manager"
    KMS_KEY = "kms_key"
    VPC = "vpc"
    SUBNET = "subnet"
    SECURITY_GROUP = "security_group"
    ENDPOINT = "endpoint"
    CONTAINER = "container"
    OTHER = "other"


class Asset(BaseModel):
    """
    Represents any asset in the cloud infrastructure.
    
    Assets are scored for criticality based on multiple factors
    including data sensitivity, business impact, and exposure.
    """
    
    # Core identification
    asset_id: str = Field(..., description="Unique asset identifier")
    asset_type: AssetType = Field(..., description="Type of asset")
    name: str = Field(default="", description="Human-readable asset name")
    
    # AWS context
    account_id: str = Field(..., description="AWS account ID")
    region: str = Field(..., description="AWS region")
    vpc_id: Optional[str] = Field(None, description="VPC ID if applicable")
    subnet_id: Optional[str] = Field(None, description="Subnet ID if applicable")
    availability_zone: Optional[str] = Field(None, description="Availability zone")
    
    # Network information
    private_ip: Optional[str] = Field(None, description="Private IP address")
    public_ip: Optional[str] = Field(None, description="Public IP if exposed")
    security_groups: List[str] = Field(default_factory=list, description="Attached security groups")
    
    # Criticality scoring
    criticality_tier: CriticalityTier = Field(default=CriticalityTier.UNKNOWN, description="Asset criticality")
    criticality_score: float = Field(default=0.5, ge=0.0, le=1.0, description="Numeric criticality (0-1)")
    
    # Scoring factors
    data_sensitivity: str = Field(default="unknown", description="Data sensitivity: public/internal/confidential/restricted")
    business_impact: str = Field(default="unknown", description="Business impact if compromised: low/medium/high/critical")
    exposure_level: str = Field(default="unknown", description="Network exposure: internal/limited/public")
    
    # Tags and metadata
    tags: Dict[str, str] = Field(default_factory=dict, description="Asset tags from cloud provider")
    environment: str = Field(default="unknown", description="Environment: production/staging/development/test")
    owner: Optional[str] = Field(None, description="Asset owner team or individual")
    application: Optional[str] = Field(None, description="Associated application")
    
    # State
    state: str = Field(default="active", description="Asset state: active/isolated/terminated")
    is_isolated: bool = Field(default=False, description="Whether asset is currently isolated")
    isolation_timestamp: Optional[datetime] = Field(None, description="When asset was isolated")
    
    # Vulnerability tracking
    vulnerability_count: int = Field(default=0, ge=0, description="Number of known vulnerabilities")
    critical_vuln_count: int = Field(default=0, ge=0, description="Number of critical vulnerabilities")
    last_scan: Optional[datetime] = Field(None, description="Last vulnerability scan time")
    
    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When asset was discovered")
    updated_at: datetime = Field(default_factory=datetime.utcnow, description="Last update time")
    
    def calculate_criticality(self) -> float:
        """
        Calculate criticality score based on multiple factors.
        
        Returns a score from 0.0 to 1.0 where higher is more critical.
        """
        score = 0.0
        
        # Data sensitivity factor (40% weight)
        sensitivity_scores = {
            "restricted": 1.0,
            "confidential": 0.8,
            "internal": 0.4,
            "public": 0.1,
            "unknown": 0.5
        }
        score += sensitivity_scores.get(self.data_sensitivity, 0.5) * 0.4
        
        # Business impact factor (35% weight)
        impact_scores = {
            "critical": 1.0,
            "high": 0.75,
            "medium": 0.5,
            "low": 0.25,
            "unknown": 0.5
        }
        score += impact_scores.get(self.business_impact, 0.5) * 0.35
        
        # Exposure factor (15% weight)
        exposure_scores = {
            "public": 1.0,
            "limited": 0.6,
            "internal": 0.2,
            "unknown": 0.5
        }
        score += exposure_scores.get(self.exposure_level, 0.5) * 0.15
        
        # Environment factor (10% weight)
        env_scores = {
            "production": 1.0,
            "staging": 0.5,
            "development": 0.2,
            "test": 0.1,
            "unknown": 0.5
        }
        score += env_scores.get(self.environment, 0.5) * 0.1
        
        return min(score, 1.0)
    
    def determine_criticality_tier(self) -> CriticalityTier:
        """
        Determine criticality tier based on score and factors.
        
        Crown Jewels are automatically classified if:
        - Data sensitivity is restricted
        - Business impact is critical
        - Tagged as crown_jewel
        """
        # Check for explicit crown jewel markers
        if self.tags.get("criticality", "").lower() == "crown_jewel":
            return CriticalityTier.CROWN_JEWEL
        if self.data_sensitivity == "restricted" and self.business_impact == "critical":
            return CriticalityTier.CROWN_JEWEL
        
        # Calculate based on score
        score = self.calculate_criticality()
        
        if score >= 0.85:
            return CriticalityTier.CROWN_JEWEL
        elif score >= 0.65:
            return CriticalityTier.HIGH
        elif score >= 0.4:
            return CriticalityTier.MEDIUM
        elif score > 0:
            return CriticalityTier.LOW
        return CriticalityTier.UNKNOWN
    
    def is_crown_jewel(self) -> bool:
        """Check if asset is a Crown Jewel."""
        return self.criticality_tier == CriticalityTier.CROWN_JEWEL
    
    def requires_approval_for_isolation(self) -> bool:
        """
        Determine if isolation requires human approval.
        
        Crown Jewels and high-criticality assets require approval.
        """
        return self.criticality_tier in [CriticalityTier.CROWN_JEWEL, CriticalityTier.HIGH]


class Device(Asset):
    """
    Represents a compute device (EC2, container, etc.) with additional details.
    """
    
    # Compute-specific fields
    instance_type: Optional[str] = Field(None, description="Instance type (e.g., t3.large)")
    platform: Optional[str] = Field(None, description="Platform: linux/windows")
    ami_id: Optional[str] = Field(None, description="AMI ID for EC2")
    
    # Network connectivity
    network_interfaces: List[str] = Field(default_factory=list, description="Network interface IDs")
    connected_assets: List[str] = Field(default_factory=list, description="Connected asset IDs")
    
    # Agent status
    ssm_managed: bool = Field(default=False, description="Whether SSM agent is active")
    edr_installed: bool = Field(default=False, description="Whether EDR agent is installed")
    
    # Runtime info
    running_processes: List[str] = Field(default_factory=list, description="Notable running processes")
    open_ports: List[int] = Field(default_factory=list, description="Open network ports")
    
    def can_use_ssm_isolation(self) -> bool:
        """Check if SSM-based isolation is possible."""
        return self.ssm_managed and self.state == "active"

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "asset_id": "i-0123456789abcdef0",
                "asset_type": "ec2_instance",
                "name": "prod-web-server-001",
                "account_id": "123456789012",
                "region": "us-east-1",
                "vpc_id": "vpc-12345678",
                "private_ip": "10.0.1.50",
                "criticality_tier": "high",
                "criticality_score": 0.75,
                "data_sensitivity": "confidential",
                "business_impact": "high",
                "environment": "production",
                "instance_type": "t3.large",
                "ssm_managed": True
            }
        }
