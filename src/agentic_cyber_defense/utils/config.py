"""
Configuration management.
"""

import os
from dataclasses import dataclass, field
from typing import Dict, Any, Optional


@dataclass
class Config:
    """Configuration for the incident response system."""
    
    # AWS settings
    aws_region: str = "us-east-1"
    aws_profile: Optional[str] = None
    quarantine_sg_id: str = "sg-quarantine"
    sns_topic_arn: Optional[str] = None
    
    # Databricks settings
    databricks_host: Optional[str] = None
    databricks_token: Optional[str] = None
    databricks_warehouse_id: Optional[str] = None
    
    # LLM settings
    llm_provider: str = "bedrock"
    default_model_tier: str = "medium"
    cost_budget_usd: float = 10.0
    
    # Pipeline settings
    dry_run: bool = False
    confidence_threshold: float = 0.7
    approval_timeout_minutes: int = 30
    
    # Rate limits
    max_isolations_per_minute: int = 10
    max_notifications_per_minute: int = 50
    max_llm_calls_per_minute: int = 30
    
    # Notification settings
    slack_webhook_url: Optional[str] = None
    pagerduty_api_key: Optional[str] = None
    
    # Feature flags
    enable_checkpointing: bool = True
    enable_audit_logging: bool = True
    enable_pii_redaction: bool = True
    
    @classmethod
    def from_env(cls) -> 'Config':
        """Load configuration from environment variables."""
        return cls(
            aws_region=os.getenv("AWS_REGION", "us-east-1"),
            aws_profile=os.getenv("AWS_PROFILE"),
            quarantine_sg_id=os.getenv("QUARANTINE_SG_ID", "sg-quarantine"),
            sns_topic_arn=os.getenv("SNS_TOPIC_ARN"),
            databricks_host=os.getenv("DATABRICKS_HOST"),
            databricks_token=os.getenv("DATABRICKS_TOKEN"),
            databricks_warehouse_id=os.getenv("DATABRICKS_WAREHOUSE_ID"),
            llm_provider=os.getenv("LLM_PROVIDER", "bedrock"),
            default_model_tier=os.getenv("DEFAULT_MODEL_TIER", "medium"),
            cost_budget_usd=float(os.getenv("COST_BUDGET_USD", "10.0")),
            dry_run=os.getenv("DRY_RUN", "false").lower() == "true",
            confidence_threshold=float(os.getenv("CONFIDENCE_THRESHOLD", "0.7")),
            slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL"),
            pagerduty_api_key=os.getenv("PAGERDUTY_API_KEY"),
        )


def load_config() -> Config:
    """Load configuration from environment."""
    return Config.from_env()
