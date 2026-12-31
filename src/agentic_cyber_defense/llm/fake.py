"""
Fake LLM provider for offline testing and demos.

Provides deterministic responses for testing the incident response pipeline
without requiring cloud credentials or API calls.
"""

import json
import time
import random
from datetime import datetime
from typing import Optional, Dict, Any, List

from .base import LLMProvider, LLMResponse, ModelTier


class FakeLLMProvider(LLMProvider):
    """
    Fake LLM provider for testing and demos.
    
    Returns deterministic, realistic responses based on prompt content.
    Useful for:
    - Running demos without credentials
    - Unit testing
    - Development without API costs
    """
    
    def __init__(
        self,
        latency_ms: int = 100,
        simulate_errors: bool = False,
        error_rate: float = 0.0
    ):
        """
        Initialize fake provider.
        
        Args:
            latency_ms: Simulated latency
            simulate_errors: Whether to randomly simulate errors
            error_rate: Error probability (0-1) if simulate_errors=True
        """
        self.latency_ms = latency_ms
        self.simulate_errors = simulate_errors
        self.error_rate = error_rate
        
        # Track token usage for cost simulation
        self._total_tokens = 0
    
    def get_model_for_tier(self, tier: ModelTier) -> str:
        """Return fake model name for tier."""
        return f"fake-model-{tier.value}"
    
    def calculate_cost(
        self,
        input_tokens: int,
        output_tokens: int,
        tier: ModelTier
    ) -> float:
        """Calculate simulated cost."""
        # Use realistic cost ratios
        costs = {
            ModelTier.RULES: (0, 0),
            ModelTier.SMALL: (0.0008, 0.0024),
            ModelTier.MEDIUM: (0.00025, 0.00125),
            ModelTier.LARGE: (0.003, 0.015),
        }
        
        input_cost, output_cost = costs.get(tier, costs[ModelTier.MEDIUM])
        return round(
            (input_tokens * input_cost / 1000) + 
            (output_tokens * output_cost / 1000),
            6
        )
    
    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        tier: ModelTier = ModelTier.MEDIUM,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format: Optional[str] = None,
        **kwargs
    ) -> LLMResponse:
        """Generate fake response based on prompt content."""
        # Simulate latency
        time.sleep(self.latency_ms / 1000)
        
        # Simulate random errors
        if self.simulate_errors and random.random() < self.error_rate:
            return LLMResponse(
                content="",
                model=self.get_model_for_tier(tier),
                tier=tier,
                latency_ms=self.latency_ms,
                parse_error="Simulated API error"
            )
        
        # Generate contextual response based on prompt keywords
        content = self._generate_contextual_response(prompt, system_prompt)
        
        # Simulate token counts
        input_tokens = len(prompt.split()) * 2
        output_tokens = len(content.split()) * 2
        self._total_tokens += input_tokens + output_tokens
        
        return LLMResponse(
            content=content,
            model=self.get_model_for_tier(tier),
            tier=tier,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            cost_usd=self.calculate_cost(input_tokens, output_tokens, tier),
            latency_ms=self.latency_ms
        )
    
    async def generate_structured(
        self,
        prompt: str,
        output_schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        tier: ModelTier = ModelTier.MEDIUM,
        **kwargs
    ) -> LLMResponse:
        """Generate structured fake response matching schema."""
        time.sleep(self.latency_ms / 1000)
        
        # Generate response based on schema type
        parsed = self._generate_from_schema(output_schema, prompt)
        content = json.dumps(parsed, indent=2)
        
        input_tokens = len(prompt.split()) * 2
        output_tokens = len(content.split()) * 2
        
        return LLMResponse(
            content=content,
            model=self.get_model_for_tier(tier),
            tier=tier,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            cost_usd=self.calculate_cost(input_tokens, output_tokens, tier),
            latency_ms=self.latency_ms,
            parsed_output=parsed
        )
    
    def _generate_contextual_response(
        self,
        prompt: str,
        system_prompt: Optional[str]
    ) -> str:
        """
        Generate response based on prompt content.
        
        Order matters: check more specific keywords first (mitigation, plan)
        before general ones (attack) to avoid false positives when attack
        context appears in mitigation plan prompts.
        """
        prompt_lower = prompt.lower()
        
        # Mitigation plan responses (check first as 'attack' appears in many prompts)
        if "mitigation" in prompt_lower or ("plan" in prompt_lower and "step" in prompt_lower):
            return self._get_mitigation_response()
        
        # Isolation recommendations
        if "isolate" in prompt_lower or "quarantine" in prompt_lower:
            return self._get_isolation_response()
        
        # Prioritization responses
        if "prioritize" in prompt_lower or "critical" in prompt_lower:
            return self._get_prioritization_response()
        
        # Attack classification responses (more general, check last)
        if "classify" in prompt_lower or "attack" in prompt_lower or "mitre" in prompt_lower:
            return self._get_attack_classification_response()
        
        # Default general security response
        return self._get_default_response()
    
    def _get_attack_classification_response(self) -> str:
        """Return attack classification response."""
        return json.dumps({
            "attack_type": "data_exfiltration",
            "confidence_score": 0.87,
            "primary_tactic": "TA0010",
            "tactics": ["TA0001", "TA0008", "TA0010"],
            "techniques": [
                {
                    "technique_id": "T1048",
                    "technique_name": "Exfiltration Over Alternative Protocol",
                    "confidence": 0.85
                },
                {
                    "technique_id": "T1021",
                    "technique_name": "Remote Services",
                    "confidence": 0.72
                }
            ],
            "severity_score": 8.5,
            "indicators": [
                "Unusual outbound data volume",
                "Connection to known malicious IP",
                "Off-hours API activity"
            ],
            "reasoning": "The detected activity shows clear signs of data exfiltration with lateral movement patterns consistent with an advanced threat actor."
        }, indent=2)
    
    def _get_mitigation_response(self) -> str:
        """Return mitigation plan response."""
        return json.dumps({
            "title": "Data Exfiltration Containment and Recovery",
            "summary": "Immediate containment of compromised assets followed by credential rotation and forensic analysis.",
            "priority": "critical",
            "steps": [
                {
                    "step_number": 1,
                    "title": "Isolate compromised web server",
                    "description": "Apply quarantine security group to prevent further lateral movement",
                    "is_automated": True,
                    "priority": "critical",
                    "estimated_duration_minutes": 2
                },
                {
                    "step_number": 2,
                    "title": "Block malicious IP addresses",
                    "description": "Update WAF and security group rules to block identified malicious IPs",
                    "is_automated": True,
                    "priority": "critical",
                    "estimated_duration_minutes": 5
                },
                {
                    "step_number": 3,
                    "title": "Rotate compromised credentials",
                    "description": "Rotate all credentials that may have been exposed on affected systems",
                    "is_automated": False,
                    "priority": "high",
                    "estimated_duration_minutes": 30
                },
                {
                    "step_number": 4,
                    "title": "Capture forensic evidence",
                    "description": "Create snapshots and memory dumps for forensic analysis",
                    "is_automated": True,
                    "priority": "high",
                    "estimated_duration_minutes": 15
                },
                {
                    "step_number": 5,
                    "title": "Review and restore from backup",
                    "description": "Verify system integrity and restore from known-good backup if needed",
                    "is_automated": False,
                    "priority": "medium",
                    "estimated_duration_minutes": 60
                }
            ],
            "estimated_total_duration_minutes": 112
        }, indent=2)
    
    def _get_prioritization_response(self) -> str:
        """Return asset prioritization response."""
        return json.dumps({
            "crown_jewels": ["db-prod-001", "secrets-manager-prod"],
            "high_priority": ["web-prod-001", "api-prod-001"],
            "medium_priority": ["web-staging-001", "worker-prod-001"],
            "low_priority": ["dev-server-001"],
            "priority_order": [
                "db-prod-001",
                "secrets-manager-prod", 
                "web-prod-001",
                "api-prod-001",
                "worker-prod-001"
            ],
            "reasoning": "Database contains PII and financial data. Secrets manager holds production credentials. Web and API servers are entry points but can be replaced."
        }, indent=2)
    
    def _get_isolation_response(self) -> str:
        """Return isolation recommendation response."""
        return json.dumps({
            "recommended_actions": [
                {
                    "asset_id": "web-prod-001",
                    "method": "security_group",
                    "urgency": "immediate",
                    "reason": "Confirmed compromise, active C2 communication"
                },
                {
                    "asset_id": "db-prod-001",
                    "method": "security_group",
                    "urgency": "high",
                    "reason": "Crown Jewel with network path from compromised host",
                    "requires_approval": True
                }
            ],
            "quarantine_sg": "sg-quarantine-001",
            "rollback_possible": True
        }, indent=2)
    
    def _get_default_response(self) -> str:
        """Return default security analysis response."""
        return "Based on the security telemetry analysis, I recommend immediate investigation of the detected anomalies. The patterns suggest potential unauthorized access that warrants containment measures."
    
    def _generate_from_schema(
        self,
        schema: Dict[str, Any],
        prompt: str
    ) -> Dict[str, Any]:
        """Generate mock data matching the schema."""
        # Simplified schema-based generation
        result = {}
        
        properties = schema.get("properties", {})
        for key, prop in properties.items():
            prop_type = prop.get("type", "string")
            
            if prop_type == "string":
                result[key] = self._get_string_value(key, prompt)
            elif prop_type == "number" or prop_type == "integer":
                result[key] = self._get_number_value(key)
            elif prop_type == "boolean":
                result[key] = True
            elif prop_type == "array":
                result[key] = self._get_array_value(key)
            elif prop_type == "object":
                result[key] = {}
        
        return result
    
    def _get_string_value(self, key: str, prompt: str) -> str:
        """Generate string value based on key name."""
        if "id" in key.lower():
            return f"gen-{random.randint(1000, 9999)}"
        if "name" in key.lower():
            return "Generated Resource"
        if "type" in key.lower():
            return "detected_threat"
        if "description" in key.lower():
            return "Automatically generated description based on analysis."
        return "value"
    
    def _get_number_value(self, key: str) -> float:
        """Generate number value based on key name."""
        if "score" in key.lower() or "confidence" in key.lower():
            return round(random.uniform(0.7, 0.95), 2)
        if "count" in key.lower():
            return random.randint(1, 10)
        return random.randint(1, 100)
    
    def _get_array_value(self, key: str) -> List:
        """Generate array value based on key name."""
        if "tactic" in key.lower():
            return ["TA0001", "TA0008", "TA0010"]
        if "technique" in key.lower():
            return ["T1048", "T1021", "T1059"]
        if "asset" in key.lower():
            return ["asset-001", "asset-002"]
        return ["item1", "item2"]
