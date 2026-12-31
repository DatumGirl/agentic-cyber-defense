# Agentic AI Cybersecurity Incident Response System

A production-quality, scalable agentic AI system for automated cybersecurity incident response. Built with LangGraph for agent orchestration, AWS for runtime infrastructure, and Databricks for the data/lakehouse layer.

## Overview

This system provides automated detection, classification, and response to security incidents with built-in guardrails and human-in-the-loop approval for critical actions.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     Security Event Flow                                      │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  GuardDuty ──┐                                                              │
│              │     ┌──────────┐    ┌─────────────────────────────────────┐  │
│  CloudTrail ─┼────▶│EventBridge├───▶│          LangGraph Agent            │  │
│              │     └──────────┘    │                                     │  │
│  VPC Logs ───┘                     │  Ingest → Detect → Graph → Plan     │  │
│                                    │     │                      │        │  │
│                                    │     ▼                      ▼        │  │
│                                    │  Isolate ← Approve ← Guardrail     │  │
│                                    │     │                               │  │
│                                    │     ▼                               │  │
│                                    │  Notify → Audit                     │  │
│                                    └─────────────────────────────────────┘  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Features

- **Attack Identification**: Classify attacks using MITRE ATT&CK framework with confidence scoring
- **Attack Graph Building**: Map lateral movement paths, vulnerabilities, and blast radius
- **Device Criticality Tiering**: Categorize assets as Crown Jewels vs Low Priority
- **Automated Isolation**: Network isolation via Security Groups, NACLs, or SSM
- **Human-in-the-Loop**: Real LangGraph `interrupt()` mechanism for Crown Jewel approval
  - Graph pauses with structured `InterruptPayload` (incident summary, attack graph, proposed actions)
  - State persists via checkpointer (MemorySaver locally, DynamoDB/Postgres for AWS)
  - Resume with `Command(resume=ApprovalResumePayload)` carrying approve/reject/modify decisions
  - Approver identity recorded in audit log
  - Timeout/escalation path for unattended approvals
- **Guardrails**: Policy checks, rate limits, dry-run mode, rollback capability
- **Security**: Prompt injection defense, PII redaction, audit trail

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        GD[GuardDuty]
        CT[CloudTrail]
        VF[VPC Flow Logs]
    end
    
    subgraph Ingestion
        EB[EventBridge]
        SQS[SQS]
    end
    
    subgraph Agent[LangGraph Agent]
        IN[Ingest]
        DET[Detect]
        GR[Graph]
        PRI[Prioritize]
        PLAN[Plan]
        GUARD[Guardrail]
        APP[Approve]
        ISO[Isolate]
        NOT[Notify]
        AUD[Audit]
    end
    
    subgraph Actions
        SG[Security Groups]
        SNS[SNS]
        SLACK[Slack]
    end
    
    GD --> EB
    CT --> EB
    VF --> EB
    EB --> SQS
    SQS --> IN
    IN --> DET --> GR --> PRI --> PLAN --> GUARD --> APP --> ISO --> NOT --> AUD
    ISO --> SG
    NOT --> SNS
    NOT --> SLACK
```

## Quick Start

### Prerequisites

- Python 3.10+
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/your-org/agentic-cyber-defense.git
cd agentic-cyber-defense

# Install dependencies
pip install -e .

# Or for development
pip install -e ".[dev]"
```

### Run the Demo

The demo runs with mock adapters - no AWS or Databricks credentials required.

```bash
# Using make
make demo

# Or directly
PYTHONPATH=src python3 -m agentic_cyber_defense.demo
```

### Run Tests

```bash
make test
```

## Project Structure

```
├── src/agentic_cyber_defense/
│   ├── agents/                 # LangGraph agent and nodes
│   │   ├── incident_response_agent.py
│   │   └── nodes.py           # Pipeline nodes
│   ├── adapters/              # AWS and Databricks adapters
│   │   ├── aws_adapter.py
│   │   ├── databricks_adapter.py
│   │   └── notification_adapter.py
│   ├── models/                # Pydantic data models
│   │   ├── security_event.py
│   │   ├── attack.py
│   │   ├── asset.py
│   │   ├── attack_graph.py
│   │   ├── isolation.py
│   │   ├── mitigation.py
│   │   ├── approval.py
│   │   ├── audit.py
│   │   └── graph_state.py
│   ├── llm/                   # LLM provider abstraction
│   │   ├── bedrock.py
│   │   ├── fake.py
│   │   └── router.py
│   ├── guardrails/            # Safety and policy checks
│   │   ├── policy.py
│   │   ├── rate_limiter.py
│   │   ├── validators.py
│   │   └── approval.py
│   └── utils/
├── docs/
│   ├── system-design.md       # Architecture documentation
│   └── data-models.md         # Data model documentation
├── infra/terraform/           # AWS infrastructure
├── tests/                     # pytest test suite
├── sample_data/               # Sample attack scenarios
├── SKILLS.md                  # Agent skills documentation
└── README.md
```

## Configuration

### Environment Variables

```bash
# AWS Configuration
export AWS_REGION=us-east-1
export QUARANTINE_SG_ID=sg-xxxxxxxxx

# Databricks Configuration
export DATABRICKS_HOST=https://your-workspace.cloud.databricks.com
export DATABRICKS_TOKEN=your-token

# LLM Configuration
export LLM_PROVIDER=bedrock
export COST_BUDGET_USD=10.0

# Pipeline Configuration
export DRY_RUN=false
export CONFIDENCE_THRESHOLD=0.7

# Notifications
export SLACK_WEBHOOK_URL=https://hooks.slack.com/...
export PAGERDUTY_API_KEY=your-key
```

### Using Real AWS/Databricks

```python
from agentic_cyber_defense.agents import IncidentResponseAgent
from agentic_cyber_defense.llm import BedrockProvider
from agentic_cyber_defense.adapters import AWSAdapter, DatabricksAdapter

# Initialize with real adapters
agent = IncidentResponseAgent(
    llm_provider=BedrockProvider(region="us-east-1"),
    aws_adapter=RealAWSAdapter(),  # Implement for production
    databricks_adapter=RealDatabricksAdapter(),  # Implement for production
    dry_run=False
)

# Process security events
result = await agent.run(events)
```

## Guardrails

The system enforces multiple guardrails:

| Guardrail | Description | Enforcement |
|-----------|-------------|-------------|
| Action Allow-list | Only pre-approved action types permitted | Hard block |
| Crown Jewel Protection | Mandatory human approval for critical assets | Interrupt |
| Blast Radius Check | Approval required when >70% blast radius | Interrupt |
| Confidence Threshold | Approval required when confidence <70% | Interrupt |
| Rate Limits | Max 10 isolations/minute | **Hard block** (actions rejected) |
| Dry-run Mode | Preview all changes before execution | Soft block |
| Prompt Injection Defense | Input sanitization on all log content | Hard block |
| PII Redaction | Automatic redaction before LLM processing | Automatic |

**Rate Limit Enforcement**: Rate limit violations immediately block the action with status `FAILED` and error `rate_limit_exceeded`. This prevents runaway automation and provides clear audit trail.

## Cost Optimization

The system uses tiered model routing to minimize costs:

| Tier | Model | Use Case |
|------|-------|----------|
| Rules | None | Simple patterns (keyword matching, known IOCs) |
| Small | Claude Haiku 5.5 | Standard classification (attack type, MITRE mapping) |
| Medium | Claude Sonnet 5.5 | Complex analysis (mitigation planning) |
| Large | Claude Opus 5.5 | Critical decisions (requires escalation) |

**How Tiered Routing Works**:
1. Each LLM call goes through the `TieredModelRouter`
2. Router selects tier based on task type and prompt complexity
3. Tokens and costs are tracked across all calls and propagated to final state
4. Budget limits prevent runaway costs (default $10/run)

**Model Selection by Task**:
- `CLASSIFICATION` tasks → Small tier (fast, cheap)
- `GENERATION` tasks → Medium tier (balanced)
- `REASONING` tasks → Large tier (highest capability)
- Complex prompts auto-escalate to larger tiers

> **Note**: Model IDs and pricing change frequently. Verify current models at
> https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html
> and pricing at https://aws.amazon.com/bedrock/pricing/

Estimated cost: ~$15-20 per 1000 incidents processed (estimate, verify with current pricing).

## Infrastructure Deployment

### Terraform

```bash
cd infra/terraform

# Initialize
terraform init

# Plan
terraform plan

# Apply
terraform apply
```

This creates:
- VPC with public/private subnets
- ECS Fargate cluster
- SQS queues with dead-letter
- EventBridge rules for GuardDuty
- DynamoDB for state checkpoints
- SNS topic for notifications
- Quarantine security group
- IAM roles with least privilege

## Testing

```bash
# Run all tests
make test

# Run with coverage
make test-cov

# Run specific test file
make test-file FILE=tests/test_models.py

# Run tests matching pattern
make test-pattern PATTERN="test_crown"
```

## Documentation

- [System Design](docs/system-design.md) - Architecture, diagrams, cost/latency analysis
- [Data Models](docs/data-models.md) - Pydantic models and Delta table schemas
- [Skills](SKILLS.md) - Agent capabilities documentation

## Mocked Components

For the demo and tests, these components use mock implementations:

| Component | Mock Behavior |
|-----------|---------------|
| AWS EC2/VPC | Simulated security group operations |
| AWS SSM | Simulated command execution |
| AWS SNS | Logs notifications to console |
| Databricks | Returns sample asset/vulnerability data |
| Bedrock LLM | Returns contextual fake responses |

To use real services, implement the abstract adapter interfaces or configure with real credentials.

## Support

For issues or questions, please open an issue on GitHub:
https://github.com/DatumGirl/agentic-cyber-defense/issues

**Maintainer**: [@DatumGirl](https://github.com/DatumGirl)
