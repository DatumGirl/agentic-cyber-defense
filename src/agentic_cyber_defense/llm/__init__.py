"""
LLM Provider abstraction layer.

Supports Amazon Bedrock by default, with a fake LLM for offline testing.
Implements tiered model routing for cost optimization.
"""

from .base import LLMProvider, LLMResponse, ModelTier
from .bedrock import BedrockProvider
from .fake import FakeLLMProvider
from .router import TieredModelRouter, TaskType

__all__ = [
    "LLMProvider",
    "LLMResponse", 
    "ModelTier",
    "BedrockProvider",
    "FakeLLMProvider",
    "TieredModelRouter",
    "TaskType",
]
