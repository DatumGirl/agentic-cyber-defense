"""
Configurable checkpointer selection for LangGraph state persistence.

This module provides factory functions to create checkpointers based on
configuration, with support for:
- MemorySaver (default, in-memory)
- PostgreSQL (via langgraph-checkpoint-postgres)  
- DynamoDB (via langgraph-checkpoint-dynamodb)

Dependencies are optional - graceful errors when packages are missing.
"""

import os
import logging
from enum import Enum
from typing import Optional, Any, Dict
from langgraph.checkpoint.memory import MemorySaver

# Logger for checkpointer selection
logger = logging.getLogger(__name__)


class CheckpointerType(Enum):
    """Supported checkpointer types."""
    MEMORY = "memory"
    POSTGRES = "postgres"
    DYNAMODB = "dynamodb"


class CheckpointerError(Exception):
    """Error creating or configuring a checkpointer."""
    pass


class MissingDependencyError(CheckpointerError):
    """Required package is not installed."""
    
    def __init__(self, checkpointer_type: str, package: str):
        self.checkpointer_type = checkpointer_type
        self.package = package
        super().__init__(
            f"Cannot use {checkpointer_type} checkpointer: "
            f"package '{package}' is not installed. "
            f"Install with: pip install {package}"
        )


def create_checkpointer(
    checkpointer_type: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None
) -> Any:
    """
    Create a checkpointer based on type and configuration.
    
    Args:
        checkpointer_type: Type of checkpointer ('memory', 'postgres', 'dynamodb').
                          Defaults to CHECKPOINTER_TYPE env var or 'memory'.
        config: Configuration dict for the checkpointer. Keys depend on type:
            - memory: (no config needed)
            - postgres: connection_string (or POSTGRES_CONNECTION_STRING env var)
            - dynamodb: table_name (or DYNAMODB_TABLE_NAME env var),
                       region (or AWS_REGION env var)
    
    Returns:
        A LangGraph-compatible checkpointer instance.
        
    Raises:
        MissingDependencyError: If required package is not installed.
        CheckpointerError: If configuration is invalid.
    """
    # Determine type from args, env var, or default
    if checkpointer_type is None:
        checkpointer_type = os.getenv("CHECKPOINTER_TYPE", "memory").lower()
    else:
        checkpointer_type = checkpointer_type.lower()
    
    config = config or {}
    
    logger.info(f"Creating checkpointer of type: {checkpointer_type}")
    
    if checkpointer_type == "memory":
        return _create_memory_checkpointer()
    elif checkpointer_type == "postgres":
        return _create_postgres_checkpointer(config)
    elif checkpointer_type == "dynamodb":
        return _create_dynamodb_checkpointer(config)
    else:
        raise CheckpointerError(
            f"Unknown checkpointer type: {checkpointer_type}. "
            f"Valid types: memory, postgres, dynamodb"
        )


def _create_memory_checkpointer() -> MemorySaver:
    """Create in-memory checkpointer (default)."""
    logger.info("Using in-memory checkpointer (MemorySaver)")
    return MemorySaver()


def _create_postgres_checkpointer(config: Dict[str, Any]) -> Any:
    """
    Create PostgreSQL checkpointer.
    
    Requires langgraph-checkpoint-postgres package.
    
    Config:
        connection_string: PostgreSQL connection string
            (or set POSTGRES_CONNECTION_STRING env var)
    """
    try:
        from langgraph.checkpoint.postgres import PostgresSaver
    except ImportError:
        raise MissingDependencyError("postgres", "langgraph-checkpoint-postgres")
    
    # Get connection string from config or env var
    connection_string = config.get(
        "connection_string",
        os.getenv("POSTGRES_CONNECTION_STRING")
    )
    
    if not connection_string:
        raise CheckpointerError(
            "PostgreSQL checkpointer requires 'connection_string' in config "
            "or POSTGRES_CONNECTION_STRING environment variable"
        )
    
    logger.info("Using PostgreSQL checkpointer (PostgresSaver)")
    return PostgresSaver.from_conn_string(connection_string)


def _create_dynamodb_checkpointer(config: Dict[str, Any]) -> Any:
    """
    Create DynamoDB checkpointer.
    
    Requires langgraph-checkpoint-dynamodb package.
    
    Config:
        table_name: DynamoDB table name (or DYNAMODB_TABLE_NAME env var)
        region: AWS region (or AWS_REGION env var, default: us-east-1)
    """
    try:
        from langgraph.checkpoint.dynamodb import DynamoDBSaver
    except ImportError:
        raise MissingDependencyError("dynamodb", "langgraph-checkpoint-dynamodb")
    
    # Get table name from config or env var
    table_name = config.get(
        "table_name",
        os.getenv("DYNAMODB_TABLE_NAME")
    )
    
    if not table_name:
        raise CheckpointerError(
            "DynamoDB checkpointer requires 'table_name' in config "
            "or DYNAMODB_TABLE_NAME environment variable"
        )
    
    # Get region from config or env var (default: us-east-1)
    region = config.get(
        "region",
        os.getenv("AWS_REGION", "us-east-1")
    )
    
    logger.info(f"Using DynamoDB checkpointer (table: {table_name}, region: {region})")
    return DynamoDBSaver(table_name=table_name, region_name=region)


def get_available_checkpointers() -> Dict[str, bool]:
    """
    Check which checkpointer types are available.
    
    Returns:
        Dict mapping checkpointer type to availability (True if deps installed).
    """
    available = {"memory": True}
    
    # Check PostgreSQL
    try:
        from langgraph.checkpoint.postgres import PostgresSaver
        available["postgres"] = True
    except ImportError:
        available["postgres"] = False
    
    # Check DynamoDB
    try:
        from langgraph.checkpoint.dynamodb import DynamoDBSaver
        available["dynamodb"] = True
    except ImportError:
        available["dynamodb"] = False
    
    return available
