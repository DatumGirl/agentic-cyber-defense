"""
Rate limiting for guardrails.
"""

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict


@dataclass
class RateLimitConfig:
    """Configuration for rate limiting."""
    # Requests per time window
    max_requests: int = 100
    window_seconds: int = 60
    
    # Action-specific limits
    action_limits: Dict[str, int] = field(default_factory=lambda: {
        "isolation": 10,        # Max 10 isolations per minute
        "notification": 50,     # Max 50 notifications per minute
        "llm_call": 30,         # Max 30 LLM calls per minute
    })
    
    # Burst allowance (additional requests above limit)
    burst_allowance: int = 10
    
    # Cooldown after limit hit (seconds)
    cooldown_seconds: int = 30


class RateLimiter:
    """
    Rate limiter for controlling action frequency.
    
    Implements:
    - Sliding window rate limiting
    - Per-action type limits
    - Burst handling
    - Cooldown periods
    """
    
    def __init__(self, config: Optional[RateLimitConfig] = None):
        """
        Initialize rate limiter.
        
        Args:
            config: Rate limit configuration
        """
        self.config = config or RateLimitConfig()
        
        # Request tracking
        self._requests: List[float] = []
        self._action_requests: Dict[str, List[float]] = defaultdict(list)
        
        # Cooldown tracking
        self._cooldowns: Dict[str, float] = {}
        
        # Statistics
        self._total_allowed = 0
        self._total_denied = 0
    
    def check(
        self,
        action_type: Optional[str] = None
    ) -> tuple[bool, Optional[str]]:
        """
        Check if request is allowed under rate limits.
        
        Args:
            action_type: Type of action for action-specific limits
            
        Returns:
            Tuple of (is_allowed, denial_reason)
        """
        now = time.time()
        
        # Check cooldown
        if action_type and action_type in self._cooldowns:
            cooldown_end = self._cooldowns[action_type]
            if now < cooldown_end:
                remaining = int(cooldown_end - now)
                return False, f"Action '{action_type}' in cooldown for {remaining}s"
        
        # Clean old requests
        self._clean_old_requests(now)
        
        # Check global limit
        if len(self._requests) >= self.config.max_requests + self.config.burst_allowance:
            self._total_denied += 1
            return False, f"Global rate limit exceeded ({self.config.max_requests}/min)"
        
        # Check action-specific limit
        if action_type and action_type in self.config.action_limits:
            action_limit = self.config.action_limits[action_type]
            action_requests = self._action_requests[action_type]
            
            if len(action_requests) >= action_limit:
                # Enter cooldown
                self._cooldowns[action_type] = now + self.config.cooldown_seconds
                self._total_denied += 1
                return False, f"Action '{action_type}' rate limit exceeded ({action_limit}/min)"
        
        # Request allowed
        self._requests.append(now)
        if action_type:
            self._action_requests[action_type].append(now)
        
        self._total_allowed += 1
        return True, None
    
    def _clean_old_requests(self, now: float):
        """Remove requests outside the time window."""
        window_start = now - self.config.window_seconds
        
        # Clean global requests
        self._requests = [r for r in self._requests if r > window_start]
        
        # Clean action-specific requests
        for action_type in list(self._action_requests.keys()):
            self._action_requests[action_type] = [
                r for r in self._action_requests[action_type]
                if r > window_start
            ]
    
    def get_remaining(self, action_type: Optional[str] = None) -> int:
        """Get remaining requests allowed."""
        self._clean_old_requests(time.time())
        
        if action_type and action_type in self.config.action_limits:
            action_limit = self.config.action_limits[action_type]
            used = len(self._action_requests[action_type])
            return max(0, action_limit - used)
        
        used = len(self._requests)
        return max(0, self.config.max_requests - used)
    
    def reset(self, action_type: Optional[str] = None):
        """Reset rate limit counters."""
        if action_type:
            self._action_requests[action_type] = []
            if action_type in self._cooldowns:
                del self._cooldowns[action_type]
        else:
            self._requests = []
            self._action_requests = defaultdict(list)
            self._cooldowns = {}
    
    def get_stats(self) -> Dict[str, any]:
        """Get rate limiter statistics."""
        return {
            "total_allowed": self._total_allowed,
            "total_denied": self._total_denied,
            "current_requests": len(self._requests),
            "action_counts": {
                action: len(requests)
                for action, requests in self._action_requests.items()
            },
            "active_cooldowns": list(self._cooldowns.keys())
        }
