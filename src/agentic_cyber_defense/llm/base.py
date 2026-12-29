"""
Base LLM provider interface and types.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any


class ModelTier(str, Enum):
    """
    Model tiers for cost/latency optimization.
    
    RULES: Cheap rule-based processing
    SMALL: Small/fast model for simple tasks  
    MEDIUM: Medium model for standard tasks
    LARGE: Large model for complex reasoning
    """
    RULES = "rules"      # No LLM, just rules
    SMALL = "small"      # e.g., Claude Instant, Llama 2 7B
    MEDIUM = "medium"    # e.g., Claude 3 Haiku
    LARGE = "large"      # e.g., Claude 3 Sonnet/Opus


@dataclass
class LLMResponse:
    """Response from an LLM call."""
    content: str
    model: str
    tier: ModelTier
    
    # Token usage
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    
    # Cost tracking
    cost_usd: float = 0.0
    
    # Timing
    latency_ms: int = 0
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    # Metadata
    raw_response: Optional[Dict[str, Any]] = None
    
    # Parsing
    parsed_output: Optional[Dict[str, Any]] = None
    parse_error: Optional[str] = None
    
    @property
    def success(self) -> bool:
        """Check if response was successful."""
        return self.content and not self.parse_error


class LLMProvider(ABC):
    """
    Abstract base class for LLM providers.
    
    Implementations should handle:
    - Model selection based on tier
    - Cost calculation
    - Response parsing
    - Error handling and retries
    """
    
    @abstractmethod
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
        """
        Generate a response from the LLM.
        
        Args:
            prompt: The user prompt
            system_prompt: Optional system prompt
            tier: Model tier to use
            temperature: Sampling temperature (0-1)
            max_tokens: Maximum tokens in response
            response_format: Expected format (e.g., "json")
            **kwargs: Provider-specific parameters
            
        Returns:
            LLMResponse with content and metadata
        """
        pass
    
    @abstractmethod
    async def generate_structured(
        self,
        prompt: str,
        output_schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        tier: ModelTier = ModelTier.MEDIUM,
        **kwargs
    ) -> LLMResponse:
        """
        Generate a structured response matching the schema.
        
        Args:
            prompt: The user prompt
            output_schema: JSON schema for expected output
            system_prompt: Optional system prompt
            tier: Model tier to use
            **kwargs: Provider-specific parameters
            
        Returns:
            LLMResponse with parsed_output populated
        """
        pass
    
    @abstractmethod
    def get_model_for_tier(self, tier: ModelTier) -> str:
        """Get the model identifier for a given tier."""
        pass
    
    @abstractmethod
    def calculate_cost(
        self,
        input_tokens: int,
        output_tokens: int,
        tier: ModelTier
    ) -> float:
        """Calculate cost in USD for token usage."""
        pass
    
    def sanitize_prompt(self, prompt: str) -> str:
        """
        Sanitize prompt to prevent injection attacks.
        
        This base implementation can be overridden for
        provider-specific sanitization.
        """
        import re
        
        # Remove potential injection patterns
        dangerous_patterns = [
            r'\[INST\]',
            r'\[/INST\]',
            r'<\|im_start\|>',
            r'<\|im_end\|>',
            r'Human:',
            r'Assistant:',
            r'System:',
        ]
        
        sanitized = prompt
        for pattern in dangerous_patterns:
            sanitized = re.sub(pattern, '', sanitized, flags=re.IGNORECASE)
        
        return sanitized
