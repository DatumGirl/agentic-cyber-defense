"""
AWS adapter for security operations.

Provides interface for:
- Security Group management
- NACL operations
- SSM for host isolation
- GuardDuty/CloudTrail queries
- SNS notifications
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Any, List, Optional
import uuid


@dataclass
class AWSOperationResult:
    """Result of an AWS operation."""
    success: bool
    operation: str
    resource_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)


class AWSAdapter(ABC):
    """
    Abstract AWS adapter interface.
    
    Implementations handle actual AWS API calls or mocking.
    """
    
    @abstractmethod
    async def get_instance(self, instance_id: str) -> Optional[Dict[str, Any]]:
        """Get EC2 instance details."""
        pass
    
    @abstractmethod
    async def get_security_groups(self, instance_id: str) -> List[str]:
        """Get security groups attached to an instance."""
        pass
    
    @abstractmethod
    async def apply_quarantine_sg(
        self,
        instance_id: str,
        quarantine_sg_id: str,
        original_sg_ids: List[str]
    ) -> AWSOperationResult:
        """
        Replace instance security groups with quarantine SG.
        
        Args:
            instance_id: EC2 instance to isolate
            quarantine_sg_id: Quarantine security group ID
            original_sg_ids: Original SGs for rollback tracking
            
        Returns:
            Operation result with details
        """
        pass
    
    @abstractmethod
    async def restore_security_groups(
        self,
        instance_id: str,
        security_group_ids: List[str]
    ) -> AWSOperationResult:
        """Restore original security groups (rollback)."""
        pass
    
    @abstractmethod
    async def apply_nacl_deny(
        self,
        subnet_id: str,
        source_ip: str,
        rule_number: int = 1
    ) -> AWSOperationResult:
        """Apply NACL deny rule for an IP."""
        pass
    
    @abstractmethod
    async def remove_nacl_rule(
        self,
        nacl_id: str,
        rule_number: int
    ) -> AWSOperationResult:
        """Remove a NACL rule."""
        pass
    
    @abstractmethod
    async def ssm_isolate_host(
        self,
        instance_id: str,
        isolation_command: str = "iptables"
    ) -> AWSOperationResult:
        """
        Use SSM to isolate host via local firewall.
        
        Args:
            instance_id: Instance to isolate
            isolation_command: Isolation method (iptables/windows_firewall)
        """
        pass
    
    @abstractmethod
    async def ssm_restore_host(
        self,
        instance_id: str
    ) -> AWSOperationResult:
        """Restore host network via SSM."""
        pass
    
    @abstractmethod
    async def get_guardduty_findings(
        self,
        detector_id: str,
        severity_threshold: float = 4.0,
        max_results: int = 50
    ) -> List[Dict[str, Any]]:
        """Get GuardDuty findings above severity threshold."""
        pass
    
    @abstractmethod
    async def get_cloudtrail_events(
        self,
        start_time: datetime,
        end_time: datetime,
        event_name: Optional[str] = None,
        resource_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Query CloudTrail for events."""
        pass
    
    @abstractmethod
    async def publish_sns(
        self,
        topic_arn: str,
        message: str,
        subject: Optional[str] = None,
        attributes: Optional[Dict[str, str]] = None
    ) -> AWSOperationResult:
        """Publish message to SNS topic."""
        pass
    
    @abstractmethod
    async def list_assets(
        self,
        resource_type: str = "ec2",
        filters: Optional[Dict[str, str]] = None
    ) -> List[Dict[str, Any]]:
        """List AWS resources for asset inventory."""
        pass
    
    @abstractmethod
    async def isolate_secrets_manager(
        self,
        secret_id: str,
        disable_rotation: bool = True,
        restrict_policy: bool = True
    ) -> AWSOperationResult:
        """
        Isolate a Secrets Manager secret.
        
        Args:
            secret_id: ARN or name of the secret
            disable_rotation: Whether to disable rotation
            restrict_policy: Whether to apply restrictive resource policy
            
        Returns:
            Operation result with details
        """
        pass
    
    @abstractmethod
    async def restore_secrets_manager(
        self,
        secret_id: str,
        original_policy: Optional[Dict[str, Any]] = None
    ) -> AWSOperationResult:
        """Restore Secrets Manager access (rollback)."""
        pass
    
    @abstractmethod
    async def isolate_iam_role(
        self,
        role_name: str,
        deny_policy_arn: Optional[str] = None
    ) -> AWSOperationResult:
        """
        Isolate an IAM role by attaching deny-all policy.
        
        Args:
            role_name: Name of the IAM role
            deny_policy_arn: Custom deny policy ARN (uses default if None)
            
        Returns:
            Operation result with details
        """
        pass
    
    @abstractmethod
    async def restore_iam_role(
        self,
        role_name: str,
        deny_policy_arn: str
    ) -> AWSOperationResult:
        """Restore IAM role by removing deny policy."""
        pass


class MockAWSAdapter(AWSAdapter):
    """
    Mock AWS adapter for testing without credentials.
    
    Simulates AWS API responses for demo and testing.
    """
    
    def __init__(self):
        """Initialize mock adapter with sample data."""
        # Sample instances
        self._instances = {
            "i-web-prod-001": {
                "InstanceId": "i-web-prod-001",
                "InstanceType": "t3.large",
                "State": {"Name": "running"},
                "PrivateIpAddress": "10.0.1.50",
                "PublicIpAddress": "54.123.45.67",
                "VpcId": "vpc-prod-001",
                "SubnetId": "subnet-prod-001",
                "SecurityGroups": [
                    {"GroupId": "sg-web-prod", "GroupName": "web-prod-sg"}
                ],
                "Tags": [
                    {"Key": "Name", "Value": "prod-web-server-001"},
                    {"Key": "Environment", "Value": "production"},
                    {"Key": "criticality", "Value": "high"}
                ]
            },
            "i-db-prod-001": {
                "InstanceId": "i-db-prod-001",
                "InstanceType": "r5.xlarge",
                "State": {"Name": "running"},
                "PrivateIpAddress": "10.0.2.100",
                "VpcId": "vpc-prod-001",
                "SubnetId": "subnet-prod-002",
                "SecurityGroups": [
                    {"GroupId": "sg-db-prod", "GroupName": "db-prod-sg"}
                ],
                "Tags": [
                    {"Key": "Name", "Value": "prod-database-001"},
                    {"Key": "Environment", "Value": "production"},
                    {"Key": "criticality", "Value": "crown_jewel"},
                    {"Key": "data_sensitivity", "Value": "restricted"}
                ]
            },
            "i-api-prod-001": {
                "InstanceId": "i-api-prod-001",
                "InstanceType": "t3.medium",
                "State": {"Name": "running"},
                "PrivateIpAddress": "10.0.1.60",
                "VpcId": "vpc-prod-001",
                "SubnetId": "subnet-prod-001",
                "SecurityGroups": [
                    {"GroupId": "sg-api-prod", "GroupName": "api-prod-sg"}
                ],
                "Tags": [
                    {"Key": "Name", "Value": "prod-api-server-001"},
                    {"Key": "Environment", "Value": "production"},
                    {"Key": "criticality", "Value": "high"}
                ]
            }
        }
        
        # Sample security groups
        self._security_groups = {
            "sg-quarantine": {
                "GroupId": "sg-quarantine",
                "GroupName": "quarantine-sg",
                "Description": "Quarantine security group - blocks all traffic",
                "IpPermissions": [],
                "IpPermissionsEgress": []
            }
        }
        
        # Operation log for auditing
        self._operation_log: List[Dict[str, Any]] = []
    
    async def get_instance(self, instance_id: str) -> Optional[Dict[str, Any]]:
        """Get mock instance details."""
        return self._instances.get(instance_id)
    
    async def get_security_groups(self, instance_id: str) -> List[str]:
        """Get security groups for mock instance."""
        instance = self._instances.get(instance_id)
        if not instance:
            return []
        return [sg["GroupId"] for sg in instance.get("SecurityGroups", [])]
    
    async def apply_quarantine_sg(
        self,
        instance_id: str,
        quarantine_sg_id: str,
        original_sg_ids: List[str]
    ) -> AWSOperationResult:
        """Mock applying quarantine security group."""
        instance = self._instances.get(instance_id)
        if not instance:
            return AWSOperationResult(
                success=False,
                operation="apply_quarantine_sg",
                error=f"Instance {instance_id} not found"
            )
        
        # Simulate the change
        instance["SecurityGroups"] = [
            {"GroupId": quarantine_sg_id, "GroupName": "quarantine-sg"}
        ]
        
        result = AWSOperationResult(
            success=True,
            operation="apply_quarantine_sg",
            resource_id=instance_id,
            details={
                "original_sgs": original_sg_ids,
                "new_sg": quarantine_sg_id,
                "instance_name": self._get_tag(instance, "Name")
            }
        )
        
        self._log_operation(result)
        return result
    
    async def restore_security_groups(
        self,
        instance_id: str,
        security_group_ids: List[str]
    ) -> AWSOperationResult:
        """Mock restoring original security groups."""
        instance = self._instances.get(instance_id)
        if not instance:
            return AWSOperationResult(
                success=False,
                operation="restore_security_groups",
                error=f"Instance {instance_id} not found"
            )
        
        instance["SecurityGroups"] = [
            {"GroupId": sg_id, "GroupName": f"sg-{sg_id}"}
            for sg_id in security_group_ids
        ]
        
        result = AWSOperationResult(
            success=True,
            operation="restore_security_groups",
            resource_id=instance_id,
            details={"restored_sgs": security_group_ids}
        )
        
        self._log_operation(result)
        return result
    
    async def apply_nacl_deny(
        self,
        subnet_id: str,
        source_ip: str,
        rule_number: int = 1
    ) -> AWSOperationResult:
        """Mock applying NACL deny rule."""
        result = AWSOperationResult(
            success=True,
            operation="apply_nacl_deny",
            resource_id=f"nacl-{subnet_id}",
            details={
                "subnet_id": subnet_id,
                "source_ip": source_ip,
                "rule_number": rule_number,
                "action": "deny"
            }
        )
        
        self._log_operation(result)
        return result
    
    async def remove_nacl_rule(
        self,
        nacl_id: str,
        rule_number: int
    ) -> AWSOperationResult:
        """Mock removing NACL rule."""
        result = AWSOperationResult(
            success=True,
            operation="remove_nacl_rule",
            resource_id=nacl_id,
            details={"rule_number": rule_number}
        )
        
        self._log_operation(result)
        return result
    
    async def ssm_isolate_host(
        self,
        instance_id: str,
        isolation_command: str = "iptables"
    ) -> AWSOperationResult:
        """Mock SSM host isolation."""
        instance = self._instances.get(instance_id)
        if not instance:
            return AWSOperationResult(
                success=False,
                operation="ssm_isolate_host",
                error=f"Instance {instance_id} not found"
            )
        
        result = AWSOperationResult(
            success=True,
            operation="ssm_isolate_host",
            resource_id=instance_id,
            details={
                "command_id": f"cmd-{uuid.uuid4().hex[:8]}",
                "isolation_method": isolation_command,
                "status": "Success"
            }
        )
        
        self._log_operation(result)
        return result
    
    async def ssm_restore_host(
        self,
        instance_id: str
    ) -> AWSOperationResult:
        """Mock SSM host restoration."""
        result = AWSOperationResult(
            success=True,
            operation="ssm_restore_host",
            resource_id=instance_id,
            details={
                "command_id": f"cmd-{uuid.uuid4().hex[:8]}",
                "status": "Success"
            }
        )
        
        self._log_operation(result)
        return result
    
    async def get_guardduty_findings(
        self,
        detector_id: str,
        severity_threshold: float = 4.0,
        max_results: int = 50
    ) -> List[Dict[str, Any]]:
        """Return mock GuardDuty findings."""
        return [
            {
                "Id": "finding-001",
                "Type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
                "Severity": 8.0,
                "Title": "API call from malicious IP address",
                "Description": "An API call was made from a known malicious IP address",
                "Resource": {
                    "ResourceType": "Instance",
                    "InstanceDetails": {
                        "InstanceId": "i-web-prod-001"
                    }
                },
                "Service": {
                    "Action": {
                        "ActionType": "AWS_API_CALL",
                        "RemoteIpDetails": {
                            "IpAddressV4": "198.51.100.42"
                        }
                    }
                },
                "CreatedAt": datetime.utcnow().isoformat()
            },
            {
                "Id": "finding-002",
                "Type": "Recon:EC2/PortProbeUnprotectedPort",
                "Severity": 5.0,
                "Title": "Port scan detected",
                "Description": "Port probe on unprotected port detected",
                "Resource": {
                    "ResourceType": "Instance",
                    "InstanceDetails": {
                        "InstanceId": "i-api-prod-001"
                    }
                },
                "CreatedAt": datetime.utcnow().isoformat()
            }
        ]
    
    async def get_cloudtrail_events(
        self,
        start_time: datetime,
        end_time: datetime,
        event_name: Optional[str] = None,
        resource_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return mock CloudTrail events."""
        return [
            {
                "EventId": "ct-event-001",
                "EventName": "ConsoleLogin",
                "EventTime": datetime.utcnow().isoformat(),
                "Username": "suspicious-user",
                "SourceIPAddress": "198.51.100.42",
                "EventSource": "signin.amazonaws.com",
                "Resources": []
            },
            {
                "EventId": "ct-event-002",
                "EventName": "DescribeInstances",
                "EventTime": datetime.utcnow().isoformat(),
                "Username": "suspicious-user",
                "SourceIPAddress": "198.51.100.42",
                "EventSource": "ec2.amazonaws.com",
                "Resources": [
                    {"ResourceType": "AWS::EC2::Instance", "ResourceName": "i-web-prod-001"}
                ]
            }
        ]
    
    async def publish_sns(
        self,
        topic_arn: str,
        message: str,
        subject: Optional[str] = None,
        attributes: Optional[Dict[str, str]] = None
    ) -> AWSOperationResult:
        """Mock SNS publish."""
        result = AWSOperationResult(
            success=True,
            operation="publish_sns",
            resource_id=topic_arn,
            details={
                "message_id": f"msg-{uuid.uuid4().hex[:8]}",
                "subject": subject,
                "message_length": len(message)
            }
        )
        
        self._log_operation(result)
        return result
    
    async def list_assets(
        self,
        resource_type: str = "ec2",
        filters: Optional[Dict[str, str]] = None
    ) -> List[Dict[str, Any]]:
        """List mock assets."""
        if resource_type == "ec2":
            return list(self._instances.values())
        return []
    
    def _get_tag(self, resource: Dict[str, Any], key: str) -> Optional[str]:
        """Get tag value from resource."""
        for tag in resource.get("Tags", []):
            if tag.get("Key") == key:
                return tag.get("Value")
        return None
    
    def _log_operation(self, result: AWSOperationResult):
        """Log operation for auditing."""
        self._operation_log.append({
            "timestamp": result.timestamp.isoformat(),
            "operation": result.operation,
            "resource_id": result.resource_id,
            "success": result.success,
            "details": result.details,
            "error": result.error
        })
    
    def get_operation_log(self) -> List[Dict[str, Any]]:
        """Get all logged operations."""
        return self._operation_log
    
    async def isolate_secrets_manager(
        self,
        secret_id: str,
        disable_rotation: bool = True,
        restrict_policy: bool = True
    ) -> AWSOperationResult:
        """
        Mock Secrets Manager isolation.
        
        In production this would:
        1. Disable rotation
        2. Apply restrictive resource policy denying all access
        3. Optionally rotate the secret value immediately
        """
        result = AWSOperationResult(
            success=True,
            operation="isolate_secrets_manager",
            resource_id=secret_id,
            details={
                "rotation_disabled": disable_rotation,
                "policy_restricted": restrict_policy,
                "original_policy": {"Version": "2012-10-17", "Statement": []},
                "isolation_method": "resource_policy_deny_all"
            }
        )
        
        self._log_operation(result)
        return result
    
    async def restore_secrets_manager(
        self,
        secret_id: str,
        original_policy: Optional[Dict[str, Any]] = None
    ) -> AWSOperationResult:
        """Mock Secrets Manager restore."""
        result = AWSOperationResult(
            success=True,
            operation="restore_secrets_manager",
            resource_id=secret_id,
            details={
                "rotation_enabled": True,
                "policy_restored": True
            }
        )
        
        self._log_operation(result)
        return result
    
    async def isolate_iam_role(
        self,
        role_name: str,
        deny_policy_arn: Optional[str] = None
    ) -> AWSOperationResult:
        """
        Mock IAM role isolation.
        
        In production this would attach a deny-all managed policy.
        """
        policy_arn = deny_policy_arn or "arn:aws:iam::123456789012:policy/DenyAllAccess"
        
        result = AWSOperationResult(
            success=True,
            operation="isolate_iam_role",
            resource_id=role_name,
            details={
                "deny_policy_attached": policy_arn,
                "isolation_method": "deny_policy"
            }
        )
        
        self._log_operation(result)
        return result
    
    async def restore_iam_role(
        self,
        role_name: str,
        deny_policy_arn: str
    ) -> AWSOperationResult:
        """Mock IAM role restore."""
        result = AWSOperationResult(
            success=True,
            operation="restore_iam_role",
            resource_id=role_name,
            details={
                "deny_policy_detached": deny_policy_arn
            }
        )
        
        self._log_operation(result)
        return result.copy()
