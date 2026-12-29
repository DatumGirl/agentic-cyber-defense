"""
Human-in-the-loop approval management.
"""

import uuid
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Callable
from enum import Enum

from ..models.approval import ApprovalRequest, Approval, ApprovalStatus


class ApprovalManager:
    """
    Manages human-in-the-loop approval workflows.
    
    Used with LangGraph interrupt to pause graph execution
    while waiting for human approval on high-risk actions.
    """
    
    def __init__(
        self,
        default_timeout_minutes: int = 30,
        escalation_timeout_minutes: int = 15,
        auto_approve_low_risk: bool = False,
        notification_callback: Optional[Callable] = None
    ):
        """
        Initialize approval manager.
        
        Args:
            default_timeout_minutes: Default approval timeout
            escalation_timeout_minutes: Time before escalation
            auto_approve_low_risk: Auto-approve low risk actions
            notification_callback: Callback for sending notifications
        """
        self.default_timeout = default_timeout_minutes
        self.escalation_timeout = escalation_timeout_minutes
        self.auto_approve_low_risk = auto_approve_low_risk
        self.notification_callback = notification_callback
        
        # Pending requests
        self._pending_requests: Dict[str, ApprovalRequest] = {}
        
        # Completed approvals
        self._approvals: Dict[str, Approval] = {}
        
        # Request history
        self._history: List[Dict[str, Any]] = []
    
    def create_request(
        self,
        incident_id: str,
        action_type: str,
        action_id: str,
        title: str,
        description: str,
        affected_assets: List[str],
        proposed_action: Dict[str, Any],
        risk_level: str = "high",
        confidence_score: float = 0.5,
        crown_jewels_involved: bool = False,
        assigned_to: Optional[str] = None,
        escalation_contacts: Optional[List[str]] = None,
        timeout_minutes: Optional[int] = None
    ) -> ApprovalRequest:
        """
        Create a new approval request.
        
        Args:
            incident_id: Related incident ID
            action_type: Type of action needing approval
            action_id: ID of the specific action
            title: Request title
            description: Detailed description
            affected_assets: List of affected asset IDs
            proposed_action: Details of proposed action
            risk_level: Risk level assessment
            confidence_score: System confidence in the action
            crown_jewels_involved: Whether Crown Jewels affected
            assigned_to: Specific assignee
            escalation_contacts: Escalation contact list
            timeout_minutes: Custom timeout
            
        Returns:
            Created ApprovalRequest
        """
        timeout = timeout_minutes or self.default_timeout
        
        request = ApprovalRequest(
            request_id=f"req-{uuid.uuid4().hex[:12]}",
            incident_id=incident_id,
            action_type=action_type,
            action_id=action_id,
            title=title,
            description=description,
            risk_level=risk_level,
            confidence_score=confidence_score,
            affected_assets=affected_assets,
            crown_jewels_involved=crown_jewels_involved,
            proposed_action=proposed_action,
            expires_at=datetime.utcnow() + timedelta(minutes=timeout),
            timeout_minutes=timeout,
            assigned_to=assigned_to,
            escalation_contacts=escalation_contacts or [],
            status=ApprovalStatus.PENDING
        )
        
        # Store pending request
        self._pending_requests[request.request_id] = request
        
        # Record in history
        self._record_history("request_created", request)
        
        # Send notification if callback provided
        if self.notification_callback:
            self.notification_callback(request)
        
        return request
    
    def approve(
        self,
        request_id: str,
        approved_by: str,
        reason: str = "",
        conditions: Optional[List[str]] = None,
        modifications: Optional[Dict[str, Any]] = None
    ) -> Optional[Approval]:
        """
        Approve a pending request.
        
        Args:
            request_id: ID of request to approve
            approved_by: Who is approving
            reason: Reason for approval
            conditions: Conditions on approval
            modifications: Modifications to the action
            
        Returns:
            Approval record or None if request not found
        """
        request = self._pending_requests.get(request_id)
        if not request:
            return None
        
        # Check expiration
        if request.is_expired():
            self._handle_expiration(request)
            return None
        
        # Create approval
        approval = Approval(
            approval_id=f"apr-{uuid.uuid4().hex[:12]}",
            request_id=request_id,
            status=ApprovalStatus.APPROVED,
            decision_reason=reason,
            approved_by=approved_by,
            decided_at=datetime.utcnow(),
            response_time_seconds=int(
                (datetime.utcnow() - request.created_at).total_seconds()
            ),
            conditions=conditions or [],
            modifications=modifications or {}
        )
        
        # Update request status
        request.status = ApprovalStatus.APPROVED
        
        # Move from pending to completed
        del self._pending_requests[request_id]
        self._approvals[request_id] = approval
        
        # Record in history
        self._record_history("approved", request, approval)
        
        return approval
    
    def reject(
        self,
        request_id: str,
        rejected_by: str,
        reason: str = ""
    ) -> Optional[Approval]:
        """
        Reject a pending request.
        
        Args:
            request_id: ID of request to reject
            rejected_by: Who is rejecting
            reason: Reason for rejection
            
        Returns:
            Approval record (with rejected status) or None
        """
        request = self._pending_requests.get(request_id)
        if not request:
            return None
        
        # Create rejection record
        approval = Approval(
            approval_id=f"apr-{uuid.uuid4().hex[:12]}",
            request_id=request_id,
            status=ApprovalStatus.REJECTED,
            decision_reason=reason,
            approved_by=rejected_by,
            decided_at=datetime.utcnow(),
            response_time_seconds=int(
                (datetime.utcnow() - request.created_at).total_seconds()
            )
        )
        
        # Update request status
        request.status = ApprovalStatus.REJECTED
        
        # Move from pending to completed
        del self._pending_requests[request_id]
        self._approvals[request_id] = approval
        
        # Record in history
        self._record_history("rejected", request, approval)
        
        return approval
    
    def check_status(self, request_id: str) -> Optional[ApprovalStatus]:
        """
        Check status of an approval request.
        
        Args:
            request_id: ID of request to check
            
        Returns:
            Current status or None if not found
        """
        # Check pending
        if request_id in self._pending_requests:
            request = self._pending_requests[request_id]
            
            # Check for expiration
            if request.is_expired():
                self._handle_expiration(request)
                return ApprovalStatus.EXPIRED
            
            return request.status
        
        # Check completed
        if request_id in self._approvals:
            return self._approvals[request_id].status
        
        return None
    
    def get_pending_requests(
        self,
        incident_id: Optional[str] = None
    ) -> List[ApprovalRequest]:
        """
        Get all pending approval requests.
        
        Args:
            incident_id: Filter by incident ID
            
        Returns:
            List of pending requests
        """
        # Clean up expired requests first
        self._clean_expired()
        
        requests = list(self._pending_requests.values())
        
        if incident_id:
            requests = [r for r in requests if r.incident_id == incident_id]
        
        return requests
    
    def get_approval(self, request_id: str) -> Optional[Approval]:
        """Get completed approval by request ID."""
        return self._approvals.get(request_id)
    
    def cancel_request(self, request_id: str, reason: str = "") -> bool:
        """
        Cancel a pending request.
        
        Args:
            request_id: ID of request to cancel
            reason: Reason for cancellation
            
        Returns:
            True if cancelled, False if not found
        """
        if request_id not in self._pending_requests:
            return False
        
        request = self._pending_requests[request_id]
        request.status = ApprovalStatus.CANCELLED
        
        del self._pending_requests[request_id]
        
        self._record_history("cancelled", request, metadata={"reason": reason})
        
        return True
    
    def _handle_expiration(self, request: ApprovalRequest):
        """Handle expired request."""
        request.status = ApprovalStatus.EXPIRED
        
        if request.request_id in self._pending_requests:
            del self._pending_requests[request.request_id]
        
        self._record_history("expired", request)
    
    def _clean_expired(self):
        """Clean up expired requests."""
        expired_ids = []
        
        for request_id, request in self._pending_requests.items():
            if request.is_expired():
                expired_ids.append(request_id)
        
        for request_id in expired_ids:
            self._handle_expiration(self._pending_requests[request_id])
    
    def _record_history(
        self,
        event: str,
        request: ApprovalRequest,
        approval: Optional[Approval] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        """Record event in history."""
        self._history.append({
            "timestamp": datetime.utcnow().isoformat(),
            "event": event,
            "request_id": request.request_id,
            "incident_id": request.incident_id,
            "action_type": request.action_type,
            "approval_id": approval.approval_id if approval else None,
            "status": (approval.status.value if approval else request.status.value),
            "metadata": metadata or {}
        })
        
        # Keep only last 1000 entries
        if len(self._history) > 1000:
            self._history = self._history[-1000:]
    
    def get_history(
        self,
        incident_id: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Get approval history."""
        history = self._history.copy()
        
        if incident_id:
            history = [h for h in history if h.get("incident_id") == incident_id]
        
        return history[-limit:]
    
    def should_auto_approve(self, action: Dict[str, Any]) -> bool:
        """
        Determine if action can be auto-approved.
        
        Only for truly low-risk actions when auto_approve_low_risk is enabled.
        """
        if not self.auto_approve_low_risk:
            return False
        
        # Never auto-approve Crown Jewel actions
        if action.get("is_crown_jewel") or action.get("crown_jewels_involved"):
            return False
        
        # Never auto-approve high blast radius
        if action.get("blast_radius") in ["high", "critical"]:
            return False
        
        # Only auto-approve with high confidence
        confidence = action.get("confidence_score", 0)
        if confidence < 0.9:
            return False
        
        # Only auto-approve low risk
        risk = action.get("risk_level", "high")
        if risk not in ["low", "minimal"]:
            return False
        
        return True
