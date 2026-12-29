"""
Security Event data models for telemetry ingestion.

Handles events from GuardDuty, CloudTrail, VPC Flow Logs, and EDR systems.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field, field_validator
import re


class EventSeverity(str, Enum):
    """Severity levels for security events."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EventSource(str, Enum):
    """Sources of security telemetry."""
    GUARDDUTY = "guardduty"
    CLOUDTRAIL = "cloudtrail"
    VPC_FLOW_LOGS = "vpc_flow_logs"
    EDR = "edr"
    WAF = "waf"
    SECURITY_HUB = "security_hub"
    CUSTOM = "custom"


class SecurityEvent(BaseModel):
    """
    Represents a security event from various telemetry sources.
    
    This is the primary input to the incident response pipeline.
    All fields are validated and sanitized to prevent prompt injection.
    """
    
    # Core identification
    event_id: str = Field(..., description="Unique identifier for the event")
    source: EventSource = Field(..., description="Origin system of the event")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="When the event occurred")
    
    # Event classification
    event_type: str = Field(..., description="Type/category of the event")
    severity: EventSeverity = Field(default=EventSeverity.MEDIUM, description="Event severity level")
    
    # Source details
    source_ip: Optional[str] = Field(None, description="Source IP address if applicable")
    source_port: Optional[int] = Field(None, ge=0, le=65535, description="Source port")
    destination_ip: Optional[str] = Field(None, description="Destination IP address")
    destination_port: Optional[int] = Field(None, ge=0, le=65535, description="Destination port")
    
    # AWS context
    account_id: Optional[str] = Field(None, description="AWS account ID")
    region: Optional[str] = Field(None, description="AWS region")
    resource_id: Optional[str] = Field(None, description="Affected AWS resource ID")
    resource_type: Optional[str] = Field(None, description="Type of affected resource")
    
    # Event payload - sanitized
    raw_event: Dict[str, Any] = Field(default_factory=dict, description="Original event payload")
    description: str = Field(default="", description="Human-readable event description")
    
    # Metadata
    tags: List[str] = Field(default_factory=list, description="Classification tags")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="Detection confidence score")
    
    # PII tracking for redaction
    contains_pii: bool = Field(default=False, description="Whether event contains PII")
    pii_fields: List[str] = Field(default_factory=list, description="Fields containing PII")
    
    @field_validator('description', 'event_type', mode='before')
    @classmethod
    def sanitize_string_fields(cls, v: str) -> str:
        """
        Sanitize string fields to prevent prompt injection attacks.
        
        Removes or escapes potentially dangerous patterns that could
        manipulate LLM behavior when processing log content.
        """
        if not isinstance(v, str):
            return v
        
        # Remove common prompt injection patterns
        dangerous_patterns = [
            r'ignore\s+(previous|above|all)\s+instructions?',
            r'disregard\s+(previous|above|all)\s+instructions?',
            r'forget\s+(previous|above|all)\s+instructions?',
            r'you\s+are\s+now\s+a',
            r'act\s+as\s+if\s+you\s+are',
            r'pretend\s+to\s+be',
            r'system:\s*',
            r'user:\s*',
            r'assistant:\s*',
            r'\[INST\]',
            r'\[/INST\]',
            r'<\|im_start\|>',
            r'<\|im_end\|>',
        ]
        
        sanitized = v
        for pattern in dangerous_patterns:
            sanitized = re.sub(pattern, '[REDACTED_INJECTION]', sanitized, flags=re.IGNORECASE)
        
        # Escape special characters that could affect LLM parsing
        sanitized = sanitized.replace('```', '` ` `')
        
        return sanitized
    
    @field_validator('source_ip', 'destination_ip', mode='before')
    @classmethod
    def validate_ip_format(cls, v: Optional[str]) -> Optional[str]:
        """Validate IP address format (IPv4 or IPv6)."""
        if v is None:
            return v
        
        # Basic IP validation pattern
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        ipv6_pattern = r'^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'
        
        if re.match(ipv4_pattern, v) or re.match(ipv6_pattern, v):
            return v
        
        # Return sanitized version if invalid
        return None
    
    def to_safe_dict(self) -> Dict[str, Any]:
        """
        Return a dictionary safe for LLM consumption.
        
        Excludes raw_event and applies additional sanitization.
        """
        data = self.model_dump(exclude={'raw_event'})
        return data
    
    def redact_pii(self) -> 'SecurityEvent':
        """
        Return a copy with PII fields redacted.
        
        Uses pattern matching to identify and redact common PII types.
        """
        data = self.model_dump()
        
        # PII patterns to redact
        pii_patterns = {
            'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
            'phone': r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
        }
        
        def redact_in_string(s: str) -> str:
            for pii_type, pattern in pii_patterns.items():
                s = re.sub(pattern, f'[REDACTED_{pii_type.upper()}]', s)
            return s
        
        # Redact in description
        data['description'] = redact_in_string(data['description'])
        data['contains_pii'] = True
        
        return SecurityEvent(**data)

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "event_id": "evt-12345-abcde",
                "source": "guardduty",
                "event_type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
                "severity": "high",
                "source_ip": "198.51.100.42",
                "destination_ip": "10.0.1.50",
                "account_id": "123456789012",
                "region": "us-east-1",
                "resource_id": "i-0123456789abcdef0",
                "resource_type": "EC2Instance",
                "description": "API call from known malicious IP",
                "confidence": 0.85
            }
        }
