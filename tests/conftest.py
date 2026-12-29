"""Pytest configuration and fixtures."""

import pytest
import sys
from pathlib import Path

# Add src to path for imports
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))


@pytest.fixture
def sample_guardduty_event():
    """Sample GuardDuty event for testing."""
    return {
        "id": "test-evt-001",
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "event_type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
        "severity": 8.0,
        "source_ip": "198.51.100.42",
        "destination_ip": "10.0.1.50",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_id": "i-test-001",
        "resource_type": "EC2Instance",
        "description": "API calls from known malicious IP address"
    }


@pytest.fixture
def sample_cloudtrail_event():
    """Sample CloudTrail event for testing."""
    return {
        "id": "test-evt-002",
        "source": "aws.cloudtrail",
        "eventName": "DescribeInstances",
        "eventSource": "ec2.amazonaws.com",
        "source_ip": "198.51.100.42",
        "account_id": "123456789012",
        "region": "us-east-1"
    }


@pytest.fixture
def sample_attack_events():
    """Sample multi-event attack scenario."""
    return [
        {
            "id": "evt-001",
            "source": "guardduty",
            "event_type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
            "severity": 8.0,
            "source_ip": "198.51.100.42",
            "destination_ip": "10.0.1.50",
            "resource_id": "i-web-prod-001"
        },
        {
            "id": "evt-002",
            "source": "vpc_flow_logs",
            "event_type": "LateralMovement:InternalReconnaissance",
            "severity": 7.5,
            "srcaddr": "10.0.1.50",
            "dstaddr": "10.0.2.100",
            "resource_id": "i-db-prod-001"
        },
        {
            "id": "evt-003",
            "source": "guardduty",
            "event_type": "Exfiltration:S3/MaliciousIPCaller",
            "severity": 9.0,
            "source_ip": "10.0.1.50",
            "destination_ip": "198.51.100.42",
            "resource_id": "i-web-prod-001"
        }
    ]
