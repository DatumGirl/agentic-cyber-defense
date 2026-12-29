"""
Helper utility functions.
"""

import uuid
import hashlib
import json
from datetime import datetime
from typing import Any


def generate_id(prefix: str = "") -> str:
    """Generate a unique identifier with optional prefix."""
    unique = uuid.uuid4().hex[:12]
    if prefix:
        return f"{prefix}-{unique}"
    return unique


def format_timestamp(dt: datetime = None) -> str:
    """Format datetime as ISO 8601 string."""
    if dt is None:
        dt = datetime.utcnow()
    return dt.isoformat() + "Z"


def calculate_hash(data: Any) -> str:
    """Calculate SHA-256 hash of data."""
    if isinstance(data, dict):
        data = json.dumps(data, sort_keys=True)
    elif not isinstance(data, str):
        data = str(data)
    
    return hashlib.sha256(data.encode()).hexdigest()
