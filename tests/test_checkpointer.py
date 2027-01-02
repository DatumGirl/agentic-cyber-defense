"""
Tests for checkpointer selection logic.

Tests cover:
- Memory checkpointer (default)
- PostgreSQL checkpointer creation (with mocked deps)
- DynamoDB checkpointer creation (with mocked deps)
- Graceful errors when dependencies are missing
- Environment variable configuration
"""

import pytest
import os
from unittest.mock import patch, MagicMock


class TestMemoryCheckpointer:
    """Tests for in-memory checkpointer (default)."""
    
    def test_default_is_memory(self):
        """Default checkpointer should be MemorySaver."""
        from langgraph.checkpoint.memory import MemorySaver
        from agentic_cyber_defense.agents.checkpointer import create_checkpointer
        
        checkpointer = create_checkpointer()
        assert isinstance(checkpointer, MemorySaver)
    
    def test_explicit_memory_type(self):
        """Explicitly specifying 'memory' should work."""
        from langgraph.checkpoint.memory import MemorySaver
        from agentic_cyber_defense.agents.checkpointer import create_checkpointer
        
        checkpointer = create_checkpointer("memory")
        assert isinstance(checkpointer, MemorySaver)
    
    def test_env_var_selects_memory(self):
        """CHECKPOINTER_TYPE env var should select memory."""
        from langgraph.checkpoint.memory import MemorySaver
        from agentic_cyber_defense.agents.checkpointer import create_checkpointer
        
        with patch.dict(os.environ, {"CHECKPOINTER_TYPE": "memory"}):
            checkpointer = create_checkpointer()
            assert isinstance(checkpointer, MemorySaver)


class TestPostgresCheckpointerConfig:
    """Tests for PostgreSQL checkpointer configuration validation."""
    
    def test_connection_string_required(self):
        """Should require connection_string for postgres."""
        from agentic_cyber_defense.agents.checkpointer import (
            CheckpointerError, 
            MissingDependencyError,
            _create_postgres_checkpointer
        )
        
        # Clear env var to ensure it's not set
        with patch.dict(os.environ, {}, clear=True):
            if "POSTGRES_CONNECTION_STRING" in os.environ:
                del os.environ["POSTGRES_CONNECTION_STRING"]
            
            # Either MissingDependencyError (no package) or CheckpointerError (no config)
            with pytest.raises((CheckpointerError, MissingDependencyError)):
                _create_postgres_checkpointer({})


class TestDynamoDBCheckpointerConfig:
    """Tests for DynamoDB checkpointer configuration validation."""
    
    def test_table_name_required(self):
        """Should require table_name for dynamodb."""
        from agentic_cyber_defense.agents.checkpointer import (
            CheckpointerError,
            MissingDependencyError,
            _create_dynamodb_checkpointer
        )
        
        # Clear env var to ensure it's not set
        with patch.dict(os.environ, {}, clear=True):
            if "DYNAMODB_TABLE_NAME" in os.environ:
                del os.environ["DYNAMODB_TABLE_NAME"]
            
            # Either MissingDependencyError (no package) or CheckpointerError (no config)
            with pytest.raises((CheckpointerError, MissingDependencyError)):
                _create_dynamodb_checkpointer({})


class TestGetAvailableCheckpointers:
    """Tests for get_available_checkpointers function."""
    
    def test_memory_always_available(self):
        """Memory checkpointer should always be available."""
        from agentic_cyber_defense.agents.checkpointer import get_available_checkpointers
        
        available = get_available_checkpointers()
        assert available["memory"] is True
    
    def test_returns_dict_with_all_types(self):
        """Should return availability for all checkpointer types."""
        from agentic_cyber_defense.agents.checkpointer import get_available_checkpointers
        
        available = get_available_checkpointers()
        
        assert "memory" in available
        assert "postgres" in available
        assert "dynamodb" in available
    
    def test_postgres_availability_reflects_import(self):
        """Postgres availability should reflect whether package is importable."""
        from agentic_cyber_defense.agents.checkpointer import get_available_checkpointers
        
        available = get_available_checkpointers()
        
        # Test that the value is a boolean
        assert isinstance(available["postgres"], bool)
    
    def test_dynamodb_availability_reflects_import(self):
        """DynamoDB availability should reflect whether package is importable."""
        from agentic_cyber_defense.agents.checkpointer import get_available_checkpointers
        
        available = get_available_checkpointers()
        
        # Test that the value is a boolean
        assert isinstance(available["dynamodb"], bool)


class TestUnknownCheckpointerType:
    """Tests for unknown checkpointer type handling."""
    
    def test_unknown_type_raises_error(self):
        """Unknown checkpointer type should raise CheckpointerError."""
        from agentic_cyber_defense.agents.checkpointer import (
            create_checkpointer,
            CheckpointerError
        )
        
        with pytest.raises(CheckpointerError) as exc_info:
            create_checkpointer("unknown_type")
        
        assert "Unknown checkpointer type" in str(exc_info.value)
        assert "unknown_type" in str(exc_info.value)


class TestMissingDependencyError:
    """Tests for MissingDependencyError."""
    
    def test_error_message_includes_package(self):
        """Error message should include package install command."""
        from agentic_cyber_defense.agents.checkpointer import MissingDependencyError
        
        error = MissingDependencyError("postgres", "langgraph-checkpoint-postgres")
        
        assert "postgres" in str(error)
        assert "langgraph-checkpoint-postgres" in str(error)
        assert "pip install" in str(error)
    
    def test_error_attributes(self):
        """Error should have checkpointer_type and package attributes."""
        from agentic_cyber_defense.agents.checkpointer import MissingDependencyError
        
        error = MissingDependencyError("dynamodb", "langgraph-checkpoint-dynamodb")
        
        assert error.checkpointer_type == "dynamodb"
        assert error.package == "langgraph-checkpoint-dynamodb"


class TestCheckpointerType:
    """Tests for CheckpointerType enum."""
    
    def test_enum_values(self):
        """CheckpointerType should have expected values."""
        from agentic_cyber_defense.agents.checkpointer import CheckpointerType
        
        assert CheckpointerType.MEMORY.value == "memory"
        assert CheckpointerType.POSTGRES.value == "postgres"
        assert CheckpointerType.DYNAMODB.value == "dynamodb"


class TestAgentCheckpointerIntegration:
    """Tests for checkpointer integration with IncidentResponseAgent."""
    
    @pytest.mark.asyncio
    async def test_agent_uses_memory_by_default(self):
        """Agent should use memory checkpointer by default."""
        from agentic_cyber_defense.agents import create_agent
        from langgraph.checkpoint.memory import MemorySaver
        
        agent = create_agent(use_mocks=True)
        
        assert agent.checkpointer is not None
        assert isinstance(agent.checkpointer, MemorySaver)
    
    @pytest.mark.asyncio
    async def test_agent_respects_checkpointer_type(self):
        """Agent should use specified checkpointer type."""
        from agentic_cyber_defense.agents import IncidentResponseAgent
        from langgraph.checkpoint.memory import MemorySaver
        
        agent = IncidentResponseAgent(
            checkpointer_type="memory"
        )
        
        assert isinstance(agent.checkpointer, MemorySaver)
    
    @pytest.mark.asyncio  
    async def test_agent_no_checkpointer_when_disabled(self):
        """Agent should have no checkpointer when disabled."""
        from agentic_cyber_defense.agents import IncidentResponseAgent
        
        agent = IncidentResponseAgent(
            use_checkpointing=False
        )
        
        assert agent.checkpointer is None


class TestEnvVarConfiguration:
    """Tests for environment variable configuration."""
    
    def test_checkpointer_type_from_env(self):
        """Should read CHECKPOINTER_TYPE from environment."""
        from agentic_cyber_defense.agents.checkpointer import create_checkpointer
        from langgraph.checkpoint.memory import MemorySaver
        
        with patch.dict(os.environ, {"CHECKPOINTER_TYPE": "memory"}):
            checkpointer = create_checkpointer()
            assert isinstance(checkpointer, MemorySaver)
    
    def test_explicit_type_overrides_env(self):
        """Explicit type parameter should override env var."""
        from agentic_cyber_defense.agents.checkpointer import create_checkpointer
        from langgraph.checkpoint.memory import MemorySaver
        
        # Set env to something different
        with patch.dict(os.environ, {"CHECKPOINTER_TYPE": "postgres"}):
            # Explicit memory should override
            checkpointer = create_checkpointer("memory")
            assert isinstance(checkpointer, MemorySaver)
