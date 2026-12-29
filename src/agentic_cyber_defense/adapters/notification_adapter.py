"""
Notification adapter for alerting support teams.

Supports multiple channels:
- SNS (AWS)
- Slack
- PagerDuty
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Any, List, Optional
from enum import Enum


class NotificationChannel(str, Enum):
    """Supported notification channels."""
    SNS = "sns"
    SLACK = "slack"
    PAGERDUTY = "pagerduty"
    EMAIL = "email"


@dataclass
class NotificationResult:
    """Result of sending a notification."""
    success: bool
    channel: NotificationChannel
    message_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)


class NotificationAdapter(ABC):
    """
    Abstract notification adapter interface.
    """
    
    @abstractmethod
    async def send_alert(
        self,
        channel: NotificationChannel,
        title: str,
        message: str,
        severity: str = "high",
        metadata: Optional[Dict[str, Any]] = None
    ) -> NotificationResult:
        """Send an alert notification."""
        pass
    
    @abstractmethod
    async def send_approval_request(
        self,
        channel: NotificationChannel,
        request_id: str,
        title: str,
        description: str,
        action_details: Dict[str, Any],
        callback_url: Optional[str] = None
    ) -> NotificationResult:
        """Send approval request notification with action buttons."""
        pass
    
    @abstractmethod
    async def send_incident_update(
        self,
        channel: NotificationChannel,
        incident_id: str,
        update_type: str,
        message: str
    ) -> NotificationResult:
        """Send incident status update."""
        pass


class MockNotificationAdapter(NotificationAdapter):
    """
    Mock notification adapter for testing.
    
    Records all notifications for verification without
    actually sending to external services.
    """
    
    def __init__(self):
        """Initialize mock adapter."""
        self._notifications: List[Dict[str, Any]] = []
        self._approval_requests: List[Dict[str, Any]] = []
    
    async def send_alert(
        self,
        channel: NotificationChannel,
        title: str,
        message: str,
        severity: str = "high",
        metadata: Optional[Dict[str, Any]] = None
    ) -> NotificationResult:
        """Mock send alert."""
        notification = {
            "type": "alert",
            "channel": channel.value,
            "title": title,
            "message": message,
            "severity": severity,
            "metadata": metadata or {},
            "timestamp": datetime.utcnow().isoformat()
        }
        
        self._notifications.append(notification)
        
        # Print for demo visibility
        self._print_notification(notification)
        
        return NotificationResult(
            success=True,
            channel=channel,
            message_id=f"mock-msg-{len(self._notifications)}",
            details=notification
        )
    
    async def send_approval_request(
        self,
        channel: NotificationChannel,
        request_id: str,
        title: str,
        description: str,
        action_details: Dict[str, Any],
        callback_url: Optional[str] = None
    ) -> NotificationResult:
        """Mock send approval request."""
        request = {
            "type": "approval_request",
            "channel": channel.value,
            "request_id": request_id,
            "title": title,
            "description": description,
            "action_details": action_details,
            "callback_url": callback_url,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        self._approval_requests.append(request)
        self._notifications.append(request)
        
        # Print for demo visibility
        self._print_approval_request(request)
        
        return NotificationResult(
            success=True,
            channel=channel,
            message_id=f"mock-approval-{len(self._approval_requests)}",
            details=request
        )
    
    async def send_incident_update(
        self,
        channel: NotificationChannel,
        incident_id: str,
        update_type: str,
        message: str
    ) -> NotificationResult:
        """Mock send incident update."""
        update = {
            "type": "incident_update",
            "channel": channel.value,
            "incident_id": incident_id,
            "update_type": update_type,
            "message": message,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        self._notifications.append(update)
        
        return NotificationResult(
            success=True,
            channel=channel,
            message_id=f"mock-update-{len(self._notifications)}",
            details=update
        )
    
    def _print_notification(self, notification: Dict[str, Any]):
        """Print notification for demo visibility."""
        severity = notification.get("severity", "info").upper()
        title = notification.get("title", "Notification")
        message = notification.get("message", "")
        
        print("\n" + "=" * 60)
        print(f"🚨 ALERT [{severity}]: {title}")
        print("-" * 60)
        print(message[:500])
        if len(message) > 500:
            print("... (truncated)")
        print("=" * 60 + "\n")
    
    def _print_approval_request(self, request: Dict[str, Any]):
        """Print approval request for demo visibility."""
        title = request.get("title", "Approval Required")
        description = request.get("description", "")
        
        print("\n" + "=" * 60)
        print(f"⚠️  APPROVAL REQUIRED: {title}")
        print("-" * 60)
        print(description[:500])
        print("-" * 60)
        print("Actions: [APPROVE] [REJECT]")
        print("=" * 60 + "\n")
    
    def get_all_notifications(self) -> List[Dict[str, Any]]:
        """Get all recorded notifications."""
        return self._notifications.copy()
    
    def get_approval_requests(self) -> List[Dict[str, Any]]:
        """Get all recorded approval requests."""
        return self._approval_requests.copy()
    
    def clear(self):
        """Clear recorded notifications."""
        self._notifications = []
        self._approval_requests = []
