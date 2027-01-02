"""
Amazon Bedrock LLM provider implementation.
"""

import json
import time
from datetime import datetime
from typing import Optional, Dict, Any

from .base import LLMProvider, LLMResponse, ModelTier


class BedrockProvider(LLMProvider):
    """
    Amazon Bedrock LLM provider.
    
    Supports Claude models with tiered pricing:
    - Small: Claude Haiku 5.5 (fast, cost-effective)
    - Medium: Claude Sonnet 5.5 (balanced)
    - Large: Claude Opus 5.5 (highest capability)
    
    Cost estimates (per 1M tokens, as of December 2026):
    - Haiku 5.5: ~$0.25 input / $1.25 output (estimate)
    - Sonnet 5.5: ~$3.00 input / $15.00 output (estimate)
    - Opus 5.5: ~$15.00 input / $75.00 output (estimate)
    
    Note: Model IDs and pricing should be verified against current AWS docs:
    https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html
    
    Models use inference profile IDs (global./us./eu. prefix) for cross-region
    routing. Use in-region IDs for data residency requirements.
    """
    
    # Model mappings by tier (December 2026 - verify against AWS docs)
    # Using global inference profiles for cross-region availability
    TIER_MODELS = {
        ModelTier.SMALL: "global.anthropic.claude-haiku-5-5",
        ModelTier.MEDIUM: "global.anthropic.claude-sonnet-5-5",
        ModelTier.LARGE: "global.anthropic.claude-opus-5-5",
    }
    
    # Cost per 1M tokens (input, output) - estimates, verify with AWS pricing
    TIER_COSTS = {
        ModelTier.SMALL: (0.25, 1.25),      # Haiku 5.5 (estimate)
        ModelTier.MEDIUM: (3.00, 15.00),    # Sonnet 5.5 (estimate)
        ModelTier.LARGE: (15.00, 75.00),    # Opus 5.5 (estimate)
    }
    
    def __init__(
        self,
        region: str = "us-east-1",
        profile: Optional[str] = None,
        default_tier: ModelTier = ModelTier.MEDIUM
    ):
        """
        Initialize Bedrock provider.
        
        Args:
            region: AWS region for Bedrock
            profile: AWS profile to use (optional)
            default_tier: Default model tier
        """
        self.region = region
        self.profile = profile
        self.default_tier = default_tier
        self._client = None
    
    @property
    def client(self):
        """Lazy initialization of Bedrock client."""
        if self._client is None:
            try:
                import boto3
                
                session_kwargs = {"region_name": self.region}
                if self.profile:
                    session_kwargs["profile_name"] = self.profile
                
                session = boto3.Session(**session_kwargs)
                self._client = session.client("bedrock-runtime")
            except ImportError:
                raise ImportError("boto3 is required for Bedrock provider")
            except Exception as e:
                raise RuntimeError(f"Failed to initialize Bedrock client: {e}")
        
        return self._client
    
    def get_model_for_tier(self, tier: ModelTier) -> str:
        """Get Bedrock model ID for tier."""
        if tier == ModelTier.RULES:
            return ""  # No model for rules tier
        return self.TIER_MODELS.get(tier, self.TIER_MODELS[ModelTier.MEDIUM])
    
    def calculate_cost(
        self,
        input_tokens: int,
        output_tokens: int,
        tier: ModelTier
    ) -> float:
        """Calculate cost in USD."""
        if tier == ModelTier.RULES:
            return 0.0
        
        input_cost, output_cost = self.TIER_COSTS.get(
            tier, 
            self.TIER_COSTS[ModelTier.MEDIUM]
        )
        
        # Cost per million tokens
        cost = (input_tokens * input_cost / 1_000_000) + \
               (output_tokens * output_cost / 1_000_000)
        
        return round(cost, 6)
    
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
        """Generate response using Bedrock."""
        if tier == ModelTier.RULES:
            # Return empty response for rules tier
            return LLMResponse(
                content="",
                model="rules",
                tier=tier
            )
        
        model_id = self.get_model_for_tier(tier)
        sanitized_prompt = self.sanitize_prompt(prompt)
        
        # Build Claude messages format
        messages = [{"role": "user", "content": sanitized_prompt}]
        
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": messages
        }
        
        if system_prompt:
            body["system"] = system_prompt
        
        start_time = time.time()
        
        try:
            response = self.client.invoke_model(
                modelId=model_id,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json"
            )
            
            latency_ms = int((time.time() - start_time) * 1000)
            
            response_body = json.loads(response["body"].read())
            
            content = response_body.get("content", [{}])[0].get("text", "")
            input_tokens = response_body.get("usage", {}).get("input_tokens", 0)
            output_tokens = response_body.get("usage", {}).get("output_tokens", 0)
            
            return LLMResponse(
                content=content,
                model=model_id,
                tier=tier,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=input_tokens + output_tokens,
                cost_usd=self.calculate_cost(input_tokens, output_tokens, tier),
                latency_ms=latency_ms,
                raw_response=response_body
            )
            
        except Exception as e:
            latency_ms = int((time.time() - start_time) * 1000)
            return LLMResponse(
                content="",
                model=model_id,
                tier=tier,
                latency_ms=latency_ms,
                parse_error=str(e)
            )
    
    async def generate_structured(
        self,
        prompt: str,
        output_schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        tier: ModelTier = ModelTier.MEDIUM,
        **kwargs
    ) -> LLMResponse:
        """Generate structured JSON response."""
        # Build prompt with schema instruction
        schema_str = json.dumps(output_schema, indent=2)
        
        structured_prompt = f"""{prompt}

Please respond with valid JSON matching this schema:
```json
{schema_str}
```

Respond only with the JSON object, no additional text."""

        # Add JSON format instruction to system prompt
        full_system = system_prompt or ""
        full_system += "\nYou must respond with valid JSON only. No markdown, no explanations."
        
        response = await self.generate(
            prompt=structured_prompt,
            system_prompt=full_system,
            tier=tier,
            temperature=0.0,  # Use low temperature for structured output
            **kwargs
        )
        
        # Parse JSON response
        if response.content:
            try:
                # Try to extract JSON from response
                content = response.content.strip()
                
                # Remove markdown code blocks if present
                if content.startswith("```"):
                    lines = content.split("\n")
                    content = "\n".join(lines[1:-1])
                
                parsed = json.loads(content)
                response.parsed_output = parsed
                
            except json.JSONDecodeError as e:
                response.parse_error = f"JSON parse error: {e}"
        
        return response
