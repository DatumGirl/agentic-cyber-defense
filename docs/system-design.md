# System Design: Agentic AI Cybersecurity Incident Response

## Overview

This document describes the architecture of a production-quality, scalable agentic AI system for automated cybersecurity incident response. The system uses LangGraph for agent orchestration, AWS for runtime infrastructure, and Databricks for the data/lakehouse layer.

## Architecture Diagram

```mermaid
graph TB
    subgraph "Data Sources"
        GD[GuardDuty]
        CT[CloudTrail]
        VF[VPC Flow Logs]
        EDR[EDR Agents]
    end

    subgraph "Event Ingestion Layer"
        EB[EventBridge]
        SQS[SQS Queues]
    end

    subgraph "Processing Layer"
        LAMBDA[Lambda Triggers]
        ECS[ECS Fargate Workers]
    end

    subgraph "LangGraph Agent"
        INGEST[Ingest Node]
        DETECT[Detect/Classify Node]
        GRAPH[Build Attack Graph]
        PRIORITY[Prioritize Assets]
        PLAN[Plan Mitigation]
        GUARD[Guardrail Check]
        APPROVE[Human Approval]
        ISOLATE[Isolate Node]
        NOTIFY[Notify Node]
        AUDIT[Audit Node]
    end

    subgraph "Data Layer - Databricks"
        DELTA[(Delta Tables)]
        ASSETS[(Asset Inventory)]
        VULNS[(Vulnerabilities)]
        STREAM[Streaming Telemetry]
    end

    subgraph "AWS Actions"
        SG[Security Groups]
        NACL[Network ACLs]
        SSM[SSM Commands]
    end

    subgraph "Notifications"
        SNS[SNS Topics]
        SLACK[Slack]
        PD[PagerDuty]
    end

    subgraph "LLM Layer"
        BEDROCK[Amazon Bedrock]
        ROUTER[Tiered Model Router]
    end

    subgraph "State Management"
        DDB[(DynamoDB Checkpoints)]
        CACHE[ElastiCache]
    end

    GD --> EB
    CT --> EB
    VF --> EB
    EDR --> SQS

    EB --> SQS
    SQS --> LAMBDA
    LAMBDA --> ECS

    ECS --> INGEST
    INGEST --> DETECT
    DETECT --> GRAPH
    GRAPH --> PRIORITY
    PRIORITY --> PLAN
    PLAN --> GUARD
    GUARD --> APPROVE
    APPROVE --> ISOLATE
    ISOLATE --> NOTIFY
    NOTIFY --> AUDIT

    DETECT --> ROUTER
    PLAN --> ROUTER
    ROUTER --> BEDROCK

    GRAPH --> DELTA
    PRIORITY --> ASSETS
    GRAPH --> VULNS
    INGEST --> STREAM
    AUDIT --> DELTA

    ISOLATE --> SG
    ISOLATE --> NACL
    ISOLATE --> SSM

    NOTIFY --> SNS
    NOTIFY --> SLACK
    NOTIFY --> PD

    APPROVE --> DDB
    INGEST --> CACHE
```

## LangGraph State Machine

```mermaid
stateDiagram-v2
    [*] --> Ingesting
    Ingesting --> Detecting
    Detecting --> BuildingGraph
    BuildingGraph --> Prioritizing
    Prioritizing --> Planning
    Planning --> GuardrailCheck
    
    GuardrailCheck --> AwaitingApproval: Requires Approval
    GuardrailCheck --> Isolating: Auto-approved
    
    AwaitingApproval --> Isolating: Approved
    AwaitingApproval --> Notifying: Rejected
    AwaitingApproval --> [*]: Timeout
    
    Isolating --> Notifying
    Notifying --> Auditing
    Auditing --> Completed
    Completed --> [*]
    
    Ingesting --> Failed: Error
    Detecting --> Failed: Error
    Isolating --> Failed: Error
    Failed --> [*]
```

## Sequence Diagram: Incident Response Flow

```mermaid
sequenceDiagram
    participant GD as GuardDuty
    participant EB as EventBridge
    participant SQS as SQS Queue
    participant ECS as ECS Worker
    participant LG as LangGraph Agent
    participant LLM as Bedrock LLM
    participant DB as Databricks
    participant AWS as AWS API
    participant Human as Security Analyst
    participant Slack as Slack

    GD->>EB: Security Finding
    EB->>SQS: Route Event
    SQS->>ECS: Trigger Worker
    
    ECS->>LG: Initialize Agent
    
    rect rgb(240, 240, 255)
        Note over LG: Ingest Phase
        LG->>LG: Parse & Sanitize Events
        LG->>LG: PII Redaction
    end
    
    rect rgb(255, 240, 240)
        Note over LG,LLM: Detection Phase
        LG->>LG: Apply Detection Rules
        LG->>LLM: Classify Unknown Events
        LLM-->>LG: MITRE ATT&CK Mapping
    end
    
    rect rgb(240, 255, 240)
        Note over LG,DB: Analysis Phase
        LG->>DB: Query Asset Inventory
        DB-->>LG: Asset Details
        LG->>DB: Query Vulnerabilities
        DB-->>LG: CVE Data
        LG->>LG: Build Attack Graph
        LG->>LG: Calculate Blast Radius
    end
    
    rect rgb(255, 255, 240)
        Note over LG,LLM: Planning Phase
        LG->>LLM: Generate Mitigation Plan
        LLM-->>LG: Prioritized Steps
        LG->>LG: Create Isolation Actions
    end
    
    rect rgb(240, 255, 255)
        Note over LG,Human: Approval Phase
        LG->>LG: Check Guardrails
        alt Crown Jewel Involved
            LG->>Slack: Request Approval
            LG->>LG: Checkpoint State
            Human->>Slack: Approve/Reject
            Slack->>LG: Resume with Decision
        end
    end
    
    rect rgb(255, 240, 255)
        Note over LG,AWS: Isolation Phase
        LG->>AWS: Apply Quarantine SG
        AWS-->>LG: Confirmation
        LG->>AWS: Update NACL (if needed)
    end
    
    LG->>Slack: Send Alert
    LG->>DB: Write Audit Trail
    LG->>ECS: Complete
```

## AWS Deployment Architecture

```mermaid
graph TB
    subgraph "VPC - 10.0.0.0/16"
        subgraph "Public Subnets"
            ALB[Application Load Balancer]
            NAT[NAT Gateway]
        end
        
        subgraph "Private Subnets - Compute"
            ECS1[ECS Fargate - Worker 1]
            ECS2[ECS Fargate - Worker 2]
            ECS3[ECS Fargate - Worker N]
        end
        
        subgraph "Private Subnets - Data"
            RDS[(Aurora PostgreSQL)]
            ELASTICACHE[ElastiCache Redis]
        end
    end
    
    subgraph "Event Sources"
        GUARDDUTY[GuardDuty]
        CLOUDTRAIL[CloudTrail]
        SECURITYHUB[Security Hub]
    end
    
    subgraph "Serverless Services"
        EVENTBRIDGE[EventBridge]
        SQS_MAIN[SQS - Main Queue]
        SQS_DLQ[SQS - Dead Letter]
        LAMBDA_TRIGGER[Lambda - Trigger]
        SNS[SNS - Notifications]
    end
    
    subgraph "AI/ML Services"
        BEDROCK[Bedrock - Claude]
    end
    
    subgraph "Storage"
        S3_ARTIFACTS[S3 - Artifacts]
        S3_LOGS[S3 - Logs]
        DDB_STATE[(DynamoDB - State)]
    end
    
    subgraph "Security"
        KMS[KMS - Encryption]
        SECRETS[Secrets Manager]
        WAF[WAF]
    end
    
    GUARDDUTY --> EVENTBRIDGE
    CLOUDTRAIL --> EVENTBRIDGE
    SECURITYHUB --> EVENTBRIDGE
    
    EVENTBRIDGE --> SQS_MAIN
    SQS_MAIN --> LAMBDA_TRIGGER
    LAMBDA_TRIGGER --> ECS1
    
    SQS_MAIN --> SQS_DLQ
    
    ECS1 --> BEDROCK
    ECS1 --> RDS
    ECS1 --> ELASTICACHE
    ECS1 --> DDB_STATE
    ECS1 --> SNS
    ECS1 --> S3_ARTIFACTS
    
    SNS --> SLACK[Slack Webhook]
    SNS --> PAGERDUTY[PagerDuty]
    
    KMS --> RDS
    KMS --> DDB_STATE
    KMS --> S3_ARTIFACTS
    
    SECRETS --> ECS1
    WAF --> ALB
```

## Component Details

### 1. Event Ingestion Layer

**Purpose**: Collect security telemetry from multiple sources with high availability.

**Components**:
- **EventBridge**: Routes events based on source and severity
- **SQS Queues**: Buffers events with dead-letter queues for failures
- **Lambda Triggers**: Lightweight triggers to spawn ECS tasks

**Cost Optimization**:
- SQS provides natural batching
- EventBridge rules filter low-priority events
- Lambda cold starts avoided with provisioned concurrency for critical paths

**Latency Budget**: < 500ms from event to worker spawn

### 2. LangGraph Agent

**Purpose**: Orchestrate the incident response workflow with state management.

**Nodes**:
| Node | Purpose | LLM Tier | Latency Target |
|------|---------|----------|----------------|
| Ingest | Parse, sanitize, PII redact | None | < 100ms |
| Detect | Classify attacks, MITRE mapping | Small/Medium | < 2s |
| BuildGraph | Construct attack graph | None | < 500ms |
| Prioritize | Score asset criticality | None | < 200ms |
| Plan | Generate mitigation steps | Medium/Large | < 5s |
| Guardrail | Policy and rate checks | None | < 100ms |
| Approval | Human-in-the-loop interrupt | None | 0-30min |
| Isolate | Execute isolation actions | None | < 2s |
| Notify | Send alerts | None | < 500ms |
| Audit | Write audit trail | None | < 300ms |

### 3. Tiered Model Routing

**Purpose**: Optimize cost and latency by routing to appropriate model tiers.

```mermaid
flowchart TD
    INPUT[Request] --> ROUTER{Tiered Router}
    
    ROUTER -->|Simple patterns| RULES[Rule-based<br/>$0/request]
    ROUTER -->|Standard classification| SMALL[Small Model<br/>~$0.0001/request]
    ROUTER -->|Complex analysis| MEDIUM[Medium Model<br/>~$0.001/request]
    ROUTER -->|Critical decisions| LARGE[Large Model<br/>~$0.01/request]
    
    RULES --> MERGE[Merge Results]
    SMALL --> MERGE
    MEDIUM --> MERGE
    LARGE --> MERGE
    
    subgraph "Escalation Logic"
        MERGE --> CONF{Confidence<br/>< 70%?}
        CONF -->|Yes| ESCALATE[Escalate to<br/>Higher Tier]
        CONF -->|No| OUTPUT[Return Result]
        ESCALATE --> MERGE
    end
```

**Cost Estimates** (per 1000 incidents, based on assumed token usage):

> **Note**: These are rough estimates. Verify current pricing at
> https://aws.amazon.com/bedrock/pricing/. Model IDs may change;
> verify at https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html

| Tier | Model | Usage % | Estimated Cost |
|------|-------|---------|----------------|
| Rules | N/A | 40% | $0 |
| Small | Claude Haiku 5.5 | 35% | ~$1.00 |
| Medium | Claude Sonnet 5.5 | 20% | ~$5.00 |
| Large | Claude Opus 5.5 | 5% | ~$10.00 |
| **Total** | | | **~$16 (estimate)** |

### 4. Guardrails

**Purpose**: Ensure safe, compliant automated actions.

**Checks**:
1. **Action Allow-list**: Only pre-approved action types
2. **Crown Jewel Protection**: Mandatory human approval
3. **Blast Radius Limits**: Approval for high-impact actions
4. **Confidence Thresholds**: Approval when < 70% confidence
5. **Rate Limits**: Max 10 isolations/minute
6. **Policy Compliance**: Organizational security policies
7. **Dry-run Mode**: Preview all changes

**Prompt Injection Defense**:
- Input sanitization on all log content
- PII redaction before LLM processing
- Structured output validation
- No direct log-to-prompt injection

### 5. Human-in-the-Loop (LangGraph Interrupt)

**Purpose**: Maintain human oversight for critical decisions using LangGraph's native interrupt mechanism.

**Implementation**: Uses `langgraph.types.interrupt()` and `Command(resume=...)` for true graph pause/resume.

```mermaid
sequenceDiagram
    participant Agent as LangGraph Agent
    participant CP as Checkpoint Store
    participant Notify as Slack/PagerDuty
    participant Human as Security Analyst
    
    Agent->>Agent: Detect Crown Jewel Action
    Agent->>Agent: Build InterruptPayload
    
    Note right of Agent: Payload includes:<br/>- Incident summary<br/>- Attack graph highlights<br/>- Proposed actions<br/>- Risk assessment
    
    Agent->>CP: Checkpoint State
    Agent->>Notify: Send Approval Request
    Agent->>Agent: interrupt(payload)
    
    Note over Agent: Pipeline Paused<br/>Waiting for Command(resume=...)
    
    Human->>Notify: Review Payload
    Human->>Human: Make Decision
    
    alt Approve
        Human->>Agent: Command(resume=ApprovalResumePayload)
        Note right of Human: Contains:<br/>- approver identity<br/>- decisions per action<br/>- optional modifications
    else Reject
        Human->>Agent: Command(resume=RejectPayload)
    else Timeout
        Note over Agent: Escalation triggered
    end
    
    Agent->>CP: Resume from Checkpoint
    Agent->>Agent: Apply Decisions
    Agent->>Agent: Continue Pipeline
```

**InterruptPayload Structure**:
```python
InterruptPayload(
    incident_id="INC-2024-001",
    incident_summary={...},      # Type, priority, timeline
    attack_summary=[...],        # MITRE ATT&CK mapping
    attack_graph_highlights={    # Blast radius, compromised assets
        "blast_radius_percent": 0.75,
        "crown_jewels_at_risk": 2
    },
    proposed_actions=[           # Actions needing approval
        {"action_id": "iso-001", "target": "db-prod", "is_crown_jewel": True}
    ],
    risk_assessment={...},
    timeout_minutes=30,
    escalation_contacts=["security-team@example.com"]
)
```

**ApprovalResumePayload Structure**:
```python
ApprovalResumePayload(
    approver="analyst@example.com",
    approver_role="Senior Security Analyst",
    decisions=[
        ActionApprovalDecision(
            action_id="iso-001",
            decision="approve",  # or "reject", "modify"
            reason="Confirmed threat"
        )
    ],
    ip_address="10.0.0.100"  # For audit
)
```

**Approval Triggers**:
- Crown Jewel assets involved → **always interrupt**
- Blast radius > 70% → **interrupt**
- Confidence < 70% → **interrupt**
- Policy violations detected → **interrupt**
- Low-priority actions → **auto-approve, no interrupt**

**Checkpointer Options**:
| Environment | Checkpointer | Package |
|-------------|--------------|---------|
| Local/Dev | MemorySaver | langgraph |
| AWS Prod | DynamoDB | langgraph-checkpoint-dynamodb |
| AWS Prod (alt) | PostgreSQL | langgraph-checkpoint-postgres |

### 6. Data Layer (Databricks)

**Purpose**: Provide scalable data storage and analytics.

**Delta Tables**:
- `security_telemetry`: Streaming event data
- `asset_inventory`: Asset metadata with criticality
- `vulnerability_cves`: CVE data with CVSS scores
- `incidents`: Incident records
- `audit_logs`: Immutable audit trail

**Streaming**:
- Structured Streaming for real-time telemetry
- Auto-compaction for query performance
- Z-ordering on timestamp and severity

### 7. State Checkpointing

**Purpose**: Enable recovery and human-in-the-loop workflows.

**Options**:
| Store | Latency | Cost | Durability |
|-------|---------|------|------------|
| DynamoDB | < 10ms | $$ | High |
| PostgreSQL | < 50ms | $ | High |
| Redis | < 5ms | $$$ | Medium |

**Checkpoint Data**:
- Full GraphState serialization
- Pending approval requests
- Isolation rollback data

## Failure Modes

### 1. Event Ingestion Failures

**Cause**: SQS unavailable, malformed events
**Mitigation**: 
- Dead-letter queues capture failures
- Retry with exponential backoff
- Alert on DLQ depth

### 2. LLM Failures

**Cause**: Bedrock throttling, timeout, invalid response
**Mitigation**:
- Fallback to rule-based detection
- Cached responses for common patterns
- Graceful degradation with lower confidence

### 3. AWS API Failures

**Cause**: API throttling, permission issues
**Mitigation**:
- Retry with exponential backoff
- Pre-flight permission checks
- Dry-run validation

### 4. State Checkpoint Failures

**Cause**: DynamoDB unavailable
**Mitigation**:
- In-memory fallback for short workflows
- Alert and manual intervention for long-running

### 5. Human Approval Timeout

**Cause**: No response within timeout
**Mitigation**:
- Escalation to secondary contacts
- Auto-escalate based on severity
- Default to safe state (no action)

## Security of the System Itself

### Authentication & Authorization
- IAM roles with least privilege
- Secrets Manager for credentials
- No hardcoded secrets

### Data Protection
- KMS encryption for all data at rest
- TLS 1.3 for data in transit
- PII redaction before logging

### Network Security
- VPC with private subnets
- Security groups with minimal access
- VPC endpoints for AWS services

### Audit & Compliance
- CloudTrail for API calls
- Full audit trail in Delta tables
- Hash chain for log integrity

### Input Validation
- Prompt injection detection
- Schema validation on all inputs
- Rate limiting per source

## Cost Summary

**Monthly Estimates** (1000 incidents/month):

| Component | Cost |
|-----------|------|
| ECS Fargate (workers) | $150 |
| Bedrock LLM calls | $50 |
| DynamoDB (checkpoints) | $20 |
| SQS/EventBridge | $10 |
| Databricks (Unity Catalog) | $200 |
| Data transfer | $20 |
| **Total** | **~$450/month** |

## Latency Summary

**End-to-end latency targets**:

| Scenario | Target | 95th %ile |
|----------|--------|-----------|
| Simple (rule-based) | < 5s | 3s |
| Standard (small LLM) | < 15s | 10s |
| Complex (large LLM) | < 30s | 20s |
| With approval | < 30min | 15min |
