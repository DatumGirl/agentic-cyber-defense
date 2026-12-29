"""
Databricks adapter for data/lakehouse operations.

Provides interface for:
- Delta table queries
- Asset inventory management  
- Telemetry streaming
- Vulnerability data access
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Any, List, Optional
import json


@dataclass
class DatabricksQueryResult:
    """Result of a Databricks query."""
    success: bool
    query: str
    rows: List[Dict[str, Any]] = field(default_factory=list)
    row_count: int = 0
    execution_time_ms: int = 0
    error: Optional[str] = None


class DatabricksAdapter(ABC):
    """
    Abstract Databricks adapter interface.
    
    Implementations handle actual Databricks SQL or mocking.
    """
    
    @abstractmethod
    async def execute_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None
    ) -> DatabricksQueryResult:
        """Execute a SQL query."""
        pass
    
    @abstractmethod
    async def get_assets(
        self,
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Get assets from inventory table."""
        pass
    
    @abstractmethod
    async def get_vulnerabilities(
        self,
        asset_ids: Optional[List[str]] = None,
        severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get vulnerabilities for assets."""
        pass
    
    @abstractmethod
    async def get_security_events(
        self,
        start_time: datetime,
        end_time: datetime,
        event_types: Optional[List[str]] = None,
        limit: int = 1000
    ) -> List[Dict[str, Any]]:
        """Get security events from telemetry table."""
        pass
    
    @abstractmethod
    async def write_incident(
        self,
        incident: Dict[str, Any]
    ) -> bool:
        """Write incident record to Delta table."""
        pass
    
    @abstractmethod
    async def write_audit_log(
        self,
        log_entry: Dict[str, Any]
    ) -> bool:
        """Write audit log entry."""
        pass
    
    @abstractmethod
    async def get_network_topology(
        self,
        vpc_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get network topology data for attack graph."""
        pass


class MockDatabricksAdapter(DatabricksAdapter):
    """
    Mock Databricks adapter for testing without credentials.
    
    Provides realistic sample data for demo scenarios.
    """
    
    def __init__(self):
        """Initialize mock adapter with sample data."""
        # Sample assets table
        self._assets = [
            {
                "asset_id": "i-web-prod-001",
                "asset_type": "ec2_instance",
                "name": "prod-web-server-001",
                "account_id": "123456789012",
                "region": "us-east-1",
                "vpc_id": "vpc-prod-001",
                "subnet_id": "subnet-prod-001",
                "private_ip": "10.0.1.50",
                "public_ip": "54.123.45.67",
                "criticality_tier": "high",
                "criticality_score": 0.75,
                "data_sensitivity": "confidential",
                "business_impact": "high",
                "environment": "production",
                "owner": "web-team",
                "last_updated": datetime.utcnow().isoformat()
            },
            {
                "asset_id": "i-db-prod-001",
                "asset_type": "ec2_instance",
                "name": "prod-database-001",
                "account_id": "123456789012",
                "region": "us-east-1",
                "vpc_id": "vpc-prod-001",
                "subnet_id": "subnet-prod-002",
                "private_ip": "10.0.2.100",
                "criticality_tier": "crown_jewel",
                "criticality_score": 0.95,
                "data_sensitivity": "restricted",
                "business_impact": "critical",
                "environment": "production",
                "owner": "data-team",
                "last_updated": datetime.utcnow().isoformat()
            },
            {
                "asset_id": "i-api-prod-001",
                "asset_type": "ec2_instance",
                "name": "prod-api-server-001",
                "account_id": "123456789012",
                "region": "us-east-1",
                "vpc_id": "vpc-prod-001",
                "subnet_id": "subnet-prod-001",
                "private_ip": "10.0.1.60",
                "criticality_tier": "high",
                "criticality_score": 0.70,
                "data_sensitivity": "internal",
                "business_impact": "high",
                "environment": "production",
                "owner": "api-team",
                "last_updated": datetime.utcnow().isoformat()
            },
            {
                "asset_id": "secrets-manager-prod",
                "asset_type": "secrets_manager",
                "name": "prod-secrets",
                "account_id": "123456789012",
                "region": "us-east-1",
                "criticality_tier": "crown_jewel",
                "criticality_score": 0.98,
                "data_sensitivity": "restricted",
                "business_impact": "critical",
                "environment": "production",
                "owner": "security-team",
                "last_updated": datetime.utcnow().isoformat()
            }
        ]
        
        # Sample vulnerabilities
        self._vulnerabilities = [
            {
                "vuln_id": "VULN-001",
                "cve_id": "CVE-2024-12345",
                "title": "Remote Code Execution in Web Framework",
                "severity": "critical",
                "cvss_score": 9.8,
                "affected_assets": ["i-web-prod-001"],
                "exploit_available": True,
                "exploit_in_wild": True,
                "remediation_available": True
            },
            {
                "vuln_id": "VULN-002",
                "cve_id": "CVE-2024-11111",
                "title": "SQL Injection in API Endpoint",
                "severity": "high",
                "cvss_score": 8.5,
                "affected_assets": ["i-api-prod-001"],
                "exploit_available": True,
                "exploit_in_wild": False,
                "remediation_available": True
            },
            {
                "vuln_id": "VULN-003",
                "cve_id": "CVE-2024-00001",
                "title": "Privilege Escalation in Database",
                "severity": "high",
                "cvss_score": 7.8,
                "affected_assets": ["i-db-prod-001"],
                "exploit_available": False,
                "exploit_in_wild": False,
                "remediation_available": True
            }
        ]
        
        # Sample network topology
        self._network_topology = {
            "vpc-prod-001": {
                "vpc_id": "vpc-prod-001",
                "cidr": "10.0.0.0/16",
                "subnets": [
                    {"subnet_id": "subnet-prod-001", "cidr": "10.0.1.0/24", "az": "us-east-1a"},
                    {"subnet_id": "subnet-prod-002", "cidr": "10.0.2.0/24", "az": "us-east-1b"}
                ],
                "security_groups": [
                    {
                        "sg_id": "sg-web-prod",
                        "name": "web-prod-sg",
                        "rules": [
                            {"port": 443, "source": "0.0.0.0/0", "protocol": "tcp"},
                            {"port": 80, "source": "0.0.0.0/0", "protocol": "tcp"}
                        ]
                    },
                    {
                        "sg_id": "sg-db-prod",
                        "name": "db-prod-sg",
                        "rules": [
                            {"port": 5432, "source": "sg-web-prod", "protocol": "tcp"},
                            {"port": 5432, "source": "sg-api-prod", "protocol": "tcp"}
                        ]
                    },
                    {
                        "sg_id": "sg-api-prod",
                        "name": "api-prod-sg",
                        "rules": [
                            {"port": 8080, "source": "sg-web-prod", "protocol": "tcp"}
                        ]
                    }
                ],
                "connectivity": [
                    {"from": "i-web-prod-001", "to": "i-api-prod-001", "ports": [8080]},
                    {"from": "i-web-prod-001", "to": "i-db-prod-001", "ports": [5432]},
                    {"from": "i-api-prod-001", "to": "i-db-prod-001", "ports": [5432]}
                ]
            }
        }
        
        # Written records for verification
        self._written_incidents: List[Dict[str, Any]] = []
        self._written_audit_logs: List[Dict[str, Any]] = []
    
    async def execute_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None
    ) -> DatabricksQueryResult:
        """Execute a mock SQL query."""
        # Simple query parsing for demo
        query_lower = query.lower()
        
        if "from assets" in query_lower:
            return DatabricksQueryResult(
                success=True,
                query=query,
                rows=self._assets,
                row_count=len(self._assets),
                execution_time_ms=50
            )
        
        if "from vulnerabilities" in query_lower:
            return DatabricksQueryResult(
                success=True,
                query=query,
                rows=self._vulnerabilities,
                row_count=len(self._vulnerabilities),
                execution_time_ms=30
            )
        
        return DatabricksQueryResult(
            success=True,
            query=query,
            rows=[],
            row_count=0,
            execution_time_ms=10
        )
    
    async def get_assets(
        self,
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Get assets with optional filtering."""
        assets = self._assets.copy()
        
        if filters:
            for key, value in filters.items():
                assets = [a for a in assets if a.get(key) == value]
        
        return assets[:limit]
    
    async def get_vulnerabilities(
        self,
        asset_ids: Optional[List[str]] = None,
        severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get vulnerabilities for specified assets."""
        vulns = self._vulnerabilities.copy()
        
        if asset_ids:
            vulns = [
                v for v in vulns
                if any(aid in v.get("affected_assets", []) for aid in asset_ids)
            ]
        
        if severity:
            vulns = [v for v in vulns if v.get("severity") == severity]
        
        return vulns
    
    async def get_security_events(
        self,
        start_time: datetime,
        end_time: datetime,
        event_types: Optional[List[str]] = None,
        limit: int = 1000
    ) -> List[Dict[str, Any]]:
        """Get mock security events."""
        return [
            {
                "event_id": "evt-001",
                "event_type": "unauthorized_access",
                "source": "guardduty",
                "timestamp": datetime.utcnow().isoformat(),
                "severity": "high",
                "source_ip": "198.51.100.42",
                "destination_ip": "10.0.1.50",
                "resource_id": "i-web-prod-001",
                "description": "API call from known malicious IP"
            },
            {
                "event_id": "evt-002",
                "event_type": "lateral_movement",
                "source": "vpc_flow_logs",
                "timestamp": datetime.utcnow().isoformat(),
                "severity": "high",
                "source_ip": "10.0.1.50",
                "destination_ip": "10.0.2.100",
                "resource_id": "i-db-prod-001",
                "description": "Unusual connection pattern to database"
            }
        ]
    
    async def write_incident(
        self,
        incident: Dict[str, Any]
    ) -> bool:
        """Write incident to mock table."""
        self._written_incidents.append({
            **incident,
            "written_at": datetime.utcnow().isoformat()
        })
        return True
    
    async def write_audit_log(
        self,
        log_entry: Dict[str, Any]
    ) -> bool:
        """Write audit log to mock table."""
        self._written_audit_logs.append({
            **log_entry,
            "written_at": datetime.utcnow().isoformat()
        })
        return True
    
    async def get_network_topology(
        self,
        vpc_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get network topology data."""
        if vpc_id:
            return self._network_topology.get(vpc_id, {})
        return self._network_topology
    
    def get_written_incidents(self) -> List[Dict[str, Any]]:
        """Get all written incidents for verification."""
        return self._written_incidents.copy()
    
    def get_written_audit_logs(self) -> List[Dict[str, Any]]:
        """Get all written audit logs for verification."""
        return self._written_audit_logs.copy()
