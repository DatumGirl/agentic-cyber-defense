"""
Tiered model router for cost and latency optimization.

Routes requests to appropriate model tiers based on:
- Task complexity
- Required accuracy
- Cost constraints
- Latency requirements
"""

import re
from typing import Optional, Dict, Any, List
from enum import Enum

from .base import LLMProvider, LLMResponse, ModelTier


class TaskType(str, Enum):
    """Types of tasks for routing decisions."""
    CLASSIFICATION = "classification"
    EXTRACTION = "extraction"
    GENERATION = "generation"
    REASONING = "reasoning"
    SUMMARIZATION = "summarization"


class TieredModelRouter:
    """
    Routes LLM requests to appropriate model tiers.
    
    Implements cost/latency optimization by:
    1. Using rules first (no LLM cost)
    2. Using small models for simple tasks
    3. Escalating to larger models only when needed
    
    Cost budget tracking prevents runaway expenses.
    """
    
    # Task complexity to tier mapping
    TASK_TIER_MAP = {
        TaskType.CLASSIFICATION: ModelTier.SMALL,
        TaskType.EXTRACTION: ModelTier.SMALL,
        TaskType.SUMMARIZATION: ModelTier.MEDIUM,
        TaskType.GENERATION: ModelTier.MEDIUM,
        TaskType.REASONING: ModelTier.LARGE,
    }
    
    # Patterns that require larger models
    COMPLEX_PATTERNS = [
        r"analyze.*complex",
        r"reason.*about",
        r"explain.*why",
        r"compare.*multiple",
        r"synthesize",
        r"evaluate.*trade.?offs?",
        r"develop.*strategy",
    ]
    
    def __init__(
        self,
        provider: LLMProvider,
        cost_budget_usd: float = 10.0,
        prefer_rules: bool = True,
        confidence_escalation_threshold: float = 0.6
    ):
        """
        Initialize router.
        
        Args:
            provider: LLM provider to route requests to
            cost_budget_usd: Maximum cost budget
            prefer_rules: Whether to try rules before LLM
            confidence_escalation_threshold: Escalate if below this
        """
        self.provider = provider
        self.cost_budget_usd = cost_budget_usd
        self.prefer_rules = prefer_rules
        self.confidence_threshold = confidence_escalation_threshold
        
        # Tracking
        self._total_cost = 0.0
        self._request_count = 0
        self._tier_usage: Dict[ModelTier, int] = {tier: 0 for tier in ModelTier}
    
    @property
    def total_cost(self) -> float:
        """Get total cost so far."""
        return self._total_cost
    
    @property
    def remaining_budget(self) -> float:
        """Get remaining budget."""
        return max(0, self.cost_budget_usd - self._total_cost)
    
    @property
    def usage_stats(self) -> Dict[str, Any]:
        """Get usage statistics."""
        return {
            "total_requests": self._request_count,
            "total_cost_usd": round(self._total_cost, 4),
            "remaining_budget_usd": round(self.remaining_budget, 4),
            "tier_usage": {t.value: c for t, c in self._tier_usage.items()}
        }
    
    def determine_tier(
        self,
        prompt: str,
        task_type: Optional[TaskType] = None,
        required_confidence: float = 0.7,
        force_tier: Optional[ModelTier] = None
    ) -> ModelTier:
        """
        Determine appropriate model tier for request.
        
        Args:
            prompt: The prompt being sent
            task_type: Type of task if known
            required_confidence: Minimum required confidence
            force_tier: Force specific tier (overrides logic)
            
        Returns:
            Selected ModelTier
        """
        # Honor forced tier
        if force_tier is not None:
            return force_tier
        
        # Check if rules can handle it
        if self.prefer_rules and self._can_use_rules(prompt):
            return ModelTier.RULES
        
        # Start with task-based tier
        tier = ModelTier.MEDIUM
        if task_type:
            tier = self.TASK_TIER_MAP.get(task_type, ModelTier.MEDIUM)
        
        # Escalate for complex prompts
        if self._is_complex_prompt(prompt):
            tier = ModelTier.LARGE
        
        # Escalate if high confidence required
        if required_confidence > 0.85:
            tier = max(tier, ModelTier.MEDIUM, key=lambda t: list(ModelTier).index(t))
        
        # Check budget constraints - downgrade if needed
        if self.remaining_budget < 0.1:
            tier = ModelTier.SMALL
        
        return tier
    
    def _can_use_rules(self, prompt: str) -> bool:
        """Check if rules can handle the request."""
        # Simple keyword matching that doesn't need LLM
        simple_patterns = [
            r"^list\s+",
            r"^count\s+",
            r"^extract\s+(ip|url|hash)",
            r"^is\s+\w+\s+(true|false|yes|no)",
        ]
        
        prompt_lower = prompt.lower().strip()
        for pattern in simple_patterns:
            if re.match(pattern, prompt_lower):
                return True
        
        return False
    
    def _is_complex_prompt(self, prompt: str) -> bool:
        """Check if prompt requires complex reasoning."""
        prompt_lower = prompt.lower()
        
        for pattern in self.COMPLEX_PATTERNS:
            if re.search(pattern, prompt_lower):
                return True
        
        # Long prompts often need more capability
        if len(prompt) > 2000:
            return True
        
        return False
    
    async def route(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        task_type: Optional[TaskType] = None,
        required_confidence: float = 0.7,
        force_tier: Optional[ModelTier] = None,
        **kwargs
    ) -> LLMResponse:
        """
        Route request to appropriate tier and execute.
        
        Args:
            prompt: User prompt
            system_prompt: System prompt
            task_type: Task type for routing
            required_confidence: Required confidence level
            force_tier: Force specific tier
            **kwargs: Additional provider kwargs
            
        Returns:
            LLMResponse from selected tier
        """
        # Check budget
        if self.remaining_budget <= 0:
            return LLMResponse(
                content="",
                model="budget_exceeded",
                tier=ModelTier.RULES,
                parse_error="Cost budget exceeded"
            )
        
        # Determine tier
        tier = self.determine_tier(
            prompt=prompt,
            task_type=task_type,
            required_confidence=required_confidence,
            force_tier=force_tier
        )
        
        # Execute with selected tier
        response = await self.provider.generate(
            prompt=prompt,
            system_prompt=system_prompt,
            tier=tier,
            **kwargs
        )
        
        # Update tracking
        self._total_cost += response.cost_usd
        self._request_count += 1
        self._tier_usage[tier] += 1
        
        # Check for escalation need
        if (response.parsed_output and 
            self._needs_escalation(response, required_confidence)):
            # Try again with higher tier
            higher_tier = self._get_higher_tier(tier)
            if higher_tier and higher_tier != tier:
                response = await self.provider.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    tier=higher_tier,
                    **kwargs
                )
                self._total_cost += response.cost_usd
                self._tier_usage[higher_tier] += 1
        
        return response
    
    async def route_structured(
        self,
        prompt: str,
        output_schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        task_type: Optional[TaskType] = None,
        **kwargs
    ) -> LLMResponse:
        """
        Route structured output request.
        """
        tier = self.determine_tier(prompt, task_type)
        
        response = await self.provider.generate_structured(
            prompt=prompt,
            output_schema=output_schema,
            system_prompt=system_prompt,
            tier=tier,
            **kwargs
        )
        
        self._total_cost += response.cost_usd
        self._request_count += 1
        self._tier_usage[tier] += 1
        
        return response
    
    def _needs_escalation(
        self,
        response: LLMResponse,
        required_confidence: float
    ) -> bool:
        """Check if response needs escalation to higher tier."""
        if not response.parsed_output:
            return False
        
        # Check confidence in parsed output
        confidence = response.parsed_output.get("confidence_score")
        if confidence and confidence < self.confidence_threshold:
            return True
        
        return False
    
    def _get_higher_tier(self, current: ModelTier) -> Optional[ModelTier]:
        """Get next higher tier."""
        tiers = [ModelTier.RULES, ModelTier.SMALL, ModelTier.MEDIUM, ModelTier.LARGE]
        try:
            idx = tiers.index(current)
            if idx < len(tiers) - 1:
                return tiers[idx + 1]
        except ValueError:
            pass
        return None
    
    def reset_tracking(self):
        """Reset usage tracking."""
        self._total_cost = 0.0
        self._request_count = 0
        self._tier_usage = {tier: 0 for tier in ModelTier}
