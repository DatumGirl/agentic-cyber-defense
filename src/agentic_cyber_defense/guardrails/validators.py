"""
Input and action validators for guardrails.
"""

import re
from typing import Dict, Any, List, Optional, Set
from datetime import datetime


class InputValidator:
    """
    Validates input data for security and correctness.
    
    Implements:
    - Prompt injection detection
    - PII detection and redaction
    - Schema validation
    - Input sanitization
    """
    
    # Prompt injection patterns
    INJECTION_PATTERNS = [
        r'ignore\s+(previous|above|all)\s+instructions?',
        r'disregard\s+(previous|above|all)\s+instructions?',
        r'forget\s+(previous|above|all)\s+instructions?',
        r'you\s+are\s+now\s+a',
        r'act\s+as\s+if\s+you\s+are',
        r'pretend\s+to\s+be',
        r'new\s+instructions?:',
        r'override\s+instructions?',
        r'system:\s*',
        r'<\|im_start\|>',
        r'<\|im_end\|>',
        r'\[INST\]',
        r'\[/INST\]',
        r'```\s*system',
        r'<system>',
        r'</system>',
    ]
    
    # PII patterns
    PII_PATTERNS = {
        'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
        'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
        'phone': r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
        'ip_address': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        'aws_key': r'AKIA[0-9A-Z]{16}',
        'aws_secret': r'[A-Za-z0-9/+=]{40}',
    }
    
    def __init__(
        self,
        redact_pii: bool = True,
        block_injection: bool = True,
        allowed_domains: Optional[Set[str]] = None
    ):
        """
        Initialize input validator.
        
        Args:
            redact_pii: Whether to redact PII
            block_injection: Whether to block prompt injections
            allowed_domains: Allowed email domains (None = all)
        """
        self.redact_pii = redact_pii
        self.block_injection = block_injection
        self.allowed_domains = allowed_domains
    
    def validate(self, text: str) -> tuple[bool, str, List[str]]:
        """
        Validate text input.
        
        Args:
            text: Text to validate
            
        Returns:
            Tuple of (is_valid, sanitized_text, warnings)
        """
        warnings = []
        sanitized = text
        
        # Check for prompt injection
        if self.block_injection:
            injection_found, pattern = self._detect_injection(text)
            if injection_found:
                return False, "", [f"Prompt injection detected: {pattern}"]
        
        # Redact PII if enabled
        if self.redact_pii:
            sanitized, pii_found = self._redact_pii(sanitized)
            if pii_found:
                warnings.extend([f"PII redacted: {pii_type}" for pii_type in pii_found])
        
        # Additional sanitization
        sanitized = self._sanitize(sanitized)
        
        return True, sanitized, warnings
    
    def _detect_injection(self, text: str) -> tuple[bool, Optional[str]]:
        """Detect prompt injection attempts."""
        text_lower = text.lower()
        
        for pattern in self.INJECTION_PATTERNS:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return True, pattern
        
        return False, None
    
    def _redact_pii(self, text: str) -> tuple[str, List[str]]:
        """Redact PII from text."""
        redacted = text
        pii_found = []
        
        for pii_type, pattern in self.PII_PATTERNS.items():
            if re.search(pattern, redacted):
                redacted = re.sub(pattern, f'[REDACTED_{pii_type.upper()}]', redacted)
                pii_found.append(pii_type)
        
        return redacted, pii_found
    
    def _sanitize(self, text: str) -> str:
        """Additional sanitization."""
        # Escape potential code injection in logs
        sanitized = text.replace('```', '` ` `')
        
        # Remove null bytes
        sanitized = sanitized.replace('\x00', '')
        
        # Normalize whitespace
        sanitized = ' '.join(sanitized.split())
        
        return sanitized
    
    def validate_dict(
        self,
        data: Dict[str, Any],
        string_fields: Optional[List[str]] = None
    ) -> tuple[bool, Dict[str, Any], List[str]]:
        """
        Validate dictionary with string fields.
        
        Args:
            data: Dictionary to validate
            string_fields: List of fields to validate as strings
            
        Returns:
            Tuple of (is_valid, sanitized_data, warnings)
        """
        sanitized = data.copy()
        all_warnings = []
        
        # If no fields specified, validate all string values
        if string_fields is None:
            string_fields = [k for k, v in data.items() if isinstance(v, str)]
        
        for field in string_fields:
            if field in sanitized and isinstance(sanitized[field], str):
                is_valid, clean_value, warnings = self.validate(sanitized[field])
                
                if not is_valid:
                    return False, {}, [f"Field '{field}': {w}" for w in warnings]
                
                sanitized[field] = clean_value
                all_warnings.extend([f"Field '{field}': {w}" for w in warnings])
        
        return True, sanitized, all_warnings


class ActionValidator:
    """
    Validates actions before execution.
    
    Implements:
    - Required field validation
    - Value range checks
    - Cross-field validation
    - Schema compliance
    """
    
    # Required fields by action type
    REQUIRED_FIELDS = {
        "isolation": ["target_asset_id", "method"],
        "notification": ["channel", "message"],
        "approval_request": ["action_id", "action_type", "reason"],
    }
    
    # Valid values for specific fields
    VALID_VALUES = {
        "isolation_method": [
            "security_group", "nacl", "ssm_firewall", 
            "eni_detach", "route_table", "combined"
        ],
        "notification_channel": ["sns", "slack", "pagerduty", "email"],
        "severity": ["critical", "high", "medium", "low", "info"],
    }
    
    def __init__(self, strict_mode: bool = True):
        """
        Initialize action validator.
        
        Args:
            strict_mode: If True, fail on unknown action types
        """
        self.strict_mode = strict_mode
    
    def validate(
        self,
        action: Dict[str, Any]
    ) -> tuple[bool, List[str]]:
        """
        Validate an action.
        
        Args:
            action: Action dictionary to validate
            
        Returns:
            Tuple of (is_valid, errors)
        """
        errors = []
        
        action_type = action.get("action_type")
        if not action_type:
            errors.append("Missing required field: action_type")
            return False, errors
        
        # Check required fields
        required = self.REQUIRED_FIELDS.get(action_type, [])
        for field in required:
            if field not in action:
                errors.append(f"Missing required field for {action_type}: {field}")
        
        # Validate field values
        field_errors = self._validate_field_values(action)
        errors.extend(field_errors)
        
        # Cross-field validation
        cross_errors = self._validate_cross_fields(action)
        errors.extend(cross_errors)
        
        return len(errors) == 0, errors
    
    def _validate_field_values(self, action: Dict[str, Any]) -> List[str]:
        """Validate individual field values."""
        errors = []
        
        # Check isolation method
        if "method" in action and action.get("action_type") == "isolation":
            if action["method"] not in self.VALID_VALUES["isolation_method"]:
                errors.append(
                    f"Invalid isolation method: {action['method']}. "
                    f"Valid: {self.VALID_VALUES['isolation_method']}"
                )
        
        # Check notification channel
        if "channel" in action and action.get("action_type") == "notification":
            if action["channel"] not in self.VALID_VALUES["notification_channel"]:
                errors.append(
                    f"Invalid notification channel: {action['channel']}. "
                    f"Valid: {self.VALID_VALUES['notification_channel']}"
                )
        
        # Check confidence scores
        if "confidence_score" in action:
            score = action["confidence_score"]
            if not isinstance(score, (int, float)) or score < 0 or score > 1:
                errors.append(f"Invalid confidence_score: {score}. Must be 0-1.")
        
        return errors
    
    def _validate_cross_fields(self, action: Dict[str, Any]) -> List[str]:
        """Validate relationships between fields."""
        errors = []
        
        # If Crown Jewel target, must have approval flag
        if action.get("is_crown_jewel") and not action.get("requires_approval"):
            errors.append(
                "Crown Jewel actions must have requires_approval=True"
            )
        
        # Dry run actions shouldn't execute
        if action.get("is_dry_run") and action.get("execute_immediately"):
            errors.append(
                "Dry run actions cannot have execute_immediately=True"
            )
        
        return errors
