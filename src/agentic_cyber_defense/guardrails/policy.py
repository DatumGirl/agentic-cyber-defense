"""
Policy checking and enforcement for guardrails.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional, Callable
from enum import Enum


class PolicyResult(Enum):
    """Result of a policy check."""
    ALLOWED = "allowed"
    DENIED = "denied"
    REQUIRES_APPROVAL = "requires_approval"
    WARNING = "warning"


@dataclass
class PolicyRule:
    """
    A single policy rule for action validation.
    """
    rule_id: str
    name: str
    description: str
    
    # Rule evaluation function: takes action dict, returns (result, reason)
    evaluate: Callable[[Dict[str, Any]], tuple[PolicyResult, str]]
    
    # Priority for ordering (higher = checked first)
    priority: int = 0
    
    # Whether rule is active
    enabled: bool = True
    
    # Categories
    category: str = "general"
    tags: List[str] = field(default_factory=list)


class PolicyChecker:
    """
    Policy checker for validating actions against security policies.
    
    Implements:
    - Action allow-lists
    - Resource-based restrictions
    - Time-based controls
    - Custom policy rules
    """
    
    # Default action allow-list
    ALLOWED_ACTIONS = {
        "isolation": ["apply_security_group", "apply_nacl", "ssm_firewall"],
        "notification": ["sns_publish", "slack_webhook", "pagerduty_alert"],
        "audit": ["write_log", "create_checkpoint"],
        "analysis": ["query_assets", "build_graph", "classify_attack"],
    }
    
    # Actions that always require approval
    APPROVAL_REQUIRED_ACTIONS = {
        "terminate_instance",
        "delete_security_group",
        "modify_iam_policy",
        "disable_monitoring",
    }
    
    # Blocked actions (never allowed)
    BLOCKED_ACTIONS = {
        "delete_logs",
        "disable_cloudtrail",
        "modify_audit_config",
        "delete_snapshot",
    }
    
    def __init__(
        self,
        custom_rules: Optional[List[PolicyRule]] = None,
        dry_run_mode: bool = False,
        strict_mode: bool = True
    ):
        """
        Initialize policy checker.
        
        Args:
            custom_rules: Additional policy rules
            dry_run_mode: If True, all modifications require approval
            strict_mode: If True, fail-closed on unknown actions
        """
        self.custom_rules = custom_rules or []
        self.dry_run_mode = dry_run_mode
        self.strict_mode = strict_mode
        
        # Built-in rules
        self._rules = self._create_default_rules() + self.custom_rules
        self._rules.sort(key=lambda r: r.priority, reverse=True)
        
        # Tracking
        self._check_history: List[Dict[str, Any]] = []
    
    def _create_default_rules(self) -> List[PolicyRule]:
        """Create default policy rules."""
        return [
            PolicyRule(
                rule_id="block-dangerous",
                name="Block Dangerous Actions",
                description="Block actions that could compromise security or audit capability",
                evaluate=self._check_blocked_actions,
                priority=100,
                category="security"
            ),
            PolicyRule(
                rule_id="crown-jewel-approval",
                name="Crown Jewel Approval",
                description="Require approval for actions on Crown Jewel assets",
                evaluate=self._check_crown_jewel_approval,
                priority=90,
                category="approval"
            ),
            PolicyRule(
                rule_id="high-blast-radius",
                name="High Blast Radius Check",
                description="Require approval for high blast radius actions",
                evaluate=self._check_blast_radius,
                priority=85,
                category="approval"
            ),
            PolicyRule(
                rule_id="low-confidence",
                name="Low Confidence Check",
                description="Require approval when confidence is below threshold",
                evaluate=self._check_confidence,
                priority=80,
                category="approval"
            ),
            PolicyRule(
                rule_id="action-allowlist",
                name="Action Allow-List",
                description="Only allow pre-approved action types",
                evaluate=self._check_allowlist,
                priority=50,
                category="security"
            ),
            PolicyRule(
                rule_id="dry-run-mode",
                name="Dry Run Mode",
                description="Require approval for all modifications in dry-run mode",
                evaluate=self._check_dry_run,
                priority=40,
                category="mode"
            ),
        ]
    
    def check(
        self,
        action: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> tuple[PolicyResult, List[str], List[str]]:
        """
        Check an action against all policy rules.
        
        Args:
            action: Action to check (must include 'action_type')
            context: Additional context for policy evaluation
            
        Returns:
            Tuple of (overall_result, passed_rules, failed_rules)
        """
        context = context or {}
        action_with_context = {**action, "_context": context}
        
        passed_rules: List[str] = []
        failed_rules: List[str] = []
        warnings: List[str] = []
        requires_approval = False
        denied = False
        
        for rule in self._rules:
            if not rule.enabled:
                continue
            
            try:
                result, reason = rule.evaluate(action_with_context)
                
                if result == PolicyResult.DENIED:
                    denied = True
                    failed_rules.append(f"{rule.name}: {reason}")
                elif result == PolicyResult.REQUIRES_APPROVAL:
                    requires_approval = True
                    failed_rules.append(f"{rule.name}: {reason}")
                elif result == PolicyResult.WARNING:
                    warnings.append(f"{rule.name}: {reason}")
                    passed_rules.append(rule.rule_id)
                else:
                    passed_rules.append(rule.rule_id)
                    
            except Exception as e:
                # Fail-closed on rule errors in strict mode
                if self.strict_mode:
                    denied = True
                    failed_rules.append(f"{rule.name}: Rule error - {e}")
                else:
                    warnings.append(f"{rule.name}: Rule error - {e}")
        
        # Record check
        self._record_check(action, passed_rules, failed_rules, warnings)
        
        # Determine overall result
        if denied:
            return PolicyResult.DENIED, passed_rules, failed_rules
        elif requires_approval:
            return PolicyResult.REQUIRES_APPROVAL, passed_rules, failed_rules
        elif warnings:
            return PolicyResult.WARNING, passed_rules, warnings
        else:
            return PolicyResult.ALLOWED, passed_rules, []
    
    def _check_blocked_actions(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check if action is in blocked list."""
        action_type = action.get("action_type", "")
        
        if action_type in self.BLOCKED_ACTIONS:
            return PolicyResult.DENIED, f"Action '{action_type}' is blocked by policy"
        
        return PolicyResult.ALLOWED, ""
    
    def _check_crown_jewel_approval(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check if action targets Crown Jewel assets."""
        if action.get("is_crown_jewel") or action.get("targets_crown_jewel"):
            return PolicyResult.REQUIRES_APPROVAL, "Action targets Crown Jewel asset"
        
        # Check target asset criticality
        criticality = action.get("target_criticality", "")
        if criticality == "crown_jewel":
            return PolicyResult.REQUIRES_APPROVAL, "Target asset is Crown Jewel"
        
        return PolicyResult.ALLOWED, ""
    
    def _check_blast_radius(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check blast radius of action."""
        blast_radius = action.get("blast_radius", "low")
        blast_radius_score = action.get("blast_radius_score", 0.0)
        
        if blast_radius in ["high", "critical"] or blast_radius_score > 0.7:
            return PolicyResult.REQUIRES_APPROVAL, f"High blast radius ({blast_radius})"
        
        return PolicyResult.ALLOWED, ""
    
    def _check_confidence(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check confidence level."""
        confidence = action.get("confidence_score", 1.0)
        threshold = action.get("_context", {}).get("confidence_threshold", 0.7)
        
        if confidence < threshold:
            return (
                PolicyResult.REQUIRES_APPROVAL,
                f"Confidence {confidence:.0%} below threshold {threshold:.0%}"
            )
        
        return PolicyResult.ALLOWED, ""
    
    def _check_allowlist(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check action against allow-list."""
        action_type = action.get("action_type", "")
        action_category = action.get("action_category", "")
        
        # Check if action type is in any allow-list
        all_allowed = set()
        for category, actions in self.ALLOWED_ACTIONS.items():
            all_allowed.update(actions)
        
        if action_type and action_type not in all_allowed:
            if self.strict_mode:
                return PolicyResult.DENIED, f"Action '{action_type}' not in allow-list"
            else:
                return PolicyResult.WARNING, f"Action '{action_type}' not in allow-list"
        
        return PolicyResult.ALLOWED, ""
    
    def _check_dry_run(
        self,
        action: Dict[str, Any]
    ) -> tuple[PolicyResult, str]:
        """Check dry-run mode restrictions."""
        if not self.dry_run_mode:
            return PolicyResult.ALLOWED, ""
        
        # In dry-run, any modification requires approval
        is_modification = action.get("is_modification", False)
        action_type = action.get("action_type", "")
        
        # Classify action as modification
        modification_actions = ["apply_", "modify_", "update_", "delete_", "create_"]
        if any(action_type.startswith(prefix) for prefix in modification_actions):
            is_modification = True
        
        if is_modification:
            return (
                PolicyResult.REQUIRES_APPROVAL,
                "Dry-run mode: modifications require approval"
            )
        
        return PolicyResult.ALLOWED, ""
    
    def _record_check(
        self,
        action: Dict[str, Any],
        passed: List[str],
        failed: List[str],
        warnings: List[str]
    ):
        """Record policy check for audit."""
        self._check_history.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action_type": action.get("action_type"),
            "passed_rules": passed,
            "failed_rules": failed,
            "warnings": warnings
        })
        
        # Keep only last 1000 checks
        if len(self._check_history) > 1000:
            self._check_history = self._check_history[-1000:]
    
    def get_check_history(self) -> List[Dict[str, Any]]:
        """Get policy check history."""
        return self._check_history.copy()
    
    def add_rule(self, rule: PolicyRule):
        """Add a custom policy rule."""
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority, reverse=True)
    
    def disable_rule(self, rule_id: str):
        """Disable a rule by ID."""
        for rule in self._rules:
            if rule.rule_id == rule_id:
                rule.enabled = False
                return True
        return False
