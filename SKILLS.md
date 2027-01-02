# Agent Skills Documentation

This document describes each agent skill/capability in the Agentic AI Cybersecurity Incident Response System. Skills are reusable by coding/AI agents following the SKILL.md-style format.

---

## Skill: Attack Identification

**Name**: attack-identification

**Description**: Identifies and classifies security attacks from telemetry data, mapping them to the MITRE ATT&CK framework with confidence scoring.

**When to Use**:
- When security events are ingested from GuardDuty, CloudTrail, VPC Flow Logs, or EDR systems
- When you need to classify unknown security patterns
- When mapping incidents to standardized threat taxonomies

**Steps**:
1. Parse and sanitize incoming security events
2. Apply rule-based detection patterns for known attack signatures
3. If no rule match, invoke LLM for classification
4. Map detected patterns to MITRE ATT&CK tactics and techniques
5. Calculate confidence score based on evidence strength
6. Create Attack and Alert objects with full classification

**Inputs**:
- `security_events: List[SecurityEvent]` - Parsed security events from telemetry
- `confidence_threshold: float` - Minimum confidence for auto-classification (default: 0.7)

**Outputs**:
- `attacks: List[Attack]` - Detected attacks with MITRE mapping
- `alerts: List[Alert]` - Generated alerts for SOC tracking
- `incident: Incident` - Created incident if attacks detected

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| AWS GuardDuty | Security findings | Optional |
| AWS CloudTrail | API activity logs | Optional |
| VPC Flow Logs | Network telemetry | Optional |
| Amazon Bedrock | LLM classification | Optional |
| Databricks | Historical patterns | Optional |

**Guardrails**:
- Prompt injection patterns sanitized from all event descriptions
- PII automatically redacted before LLM processing
- Confidence scores below threshold trigger human review
- Input validation rejects malformed events

**Approval Requirements**: None - read-only analysis

**Cost/Latency Notes** (estimates, verify with current AWS Bedrock pricing):
- Rule-based detection: ~100ms, $0
- Small LLM (Claude Haiku 5.5): ~1-2s, ~$0.001/event (estimate)
- Medium LLM (Claude Sonnet 5.5): ~2-3s, ~$0.005/event (estimate)
- **Tiered Model Routing**: All LLM calls go through `TieredModelRouter`
  - Routes to rules → small → medium → large based on task type
  - Classification tasks use SMALL tier
  - Complex prompts auto-escalate
  - Token/cost tracking propagated to final state

---

## Skill: Attack Graph Building

**Name**: attack-graph-building

**Description**: Constructs an attack graph showing vulnerable/affected devices, network reachability, lateral movement paths, and blast radius analysis.

**When to Use**:
- After attacks are detected and assets identified
- When analyzing lateral movement risk
- When determining blast radius for containment decisions
- When prioritizing isolation order

**Steps**:
1. Query asset inventory from Databricks for affected assets
2. Retrieve vulnerability data (CVEs) for each asset
3. Query network topology (security groups, NACLs, routes)
4. Create graph nodes for assets, vulnerabilities, and attackers
5. Create edges based on network connectivity and exploit paths
6. Calculate blast radius from compromised nodes using BFS
7. Find critical paths from entry points to crown jewels
8. Generate priority order for isolation

**Inputs**:
- `incident: Incident` - Current incident with affected assets
- `affected_assets: List[Asset]` - Assets involved in incident
- `vulnerabilities: List[Vulnerability]` - Known CVEs

**Outputs**:
- `attack_graph: AttackGraph` - Full graph with nodes, edges, paths
- `blast_radius_count: int` - Number of assets in blast radius
- `blast_radius_score: float` - Severity score (0-1)
- `critical_paths: List[List[str]]` - Paths to crown jewels
- `priority_order: List[str]` - Isolation priority ordering

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| Databricks SQL | Asset inventory query | Yes |
| Databricks SQL | Vulnerability data | Yes |
| AWS EC2 API | Security group topology | Optional |
| AWS VPC API | Network topology | Optional |

**Guardrails**:
- Graph size limited to prevent memory exhaustion
- Path search depth limited (default: 10 hops)
- Edge probability filtering (minimum: 0.3)

**Approval Requirements**: None - read-only analysis

**Cost/Latency Notes**:
- Databricks queries: ~200-500ms
- Graph construction: ~100-300ms
- Blast radius BFS: ~50ms for typical graphs
- Total: ~300-800ms

---

## Skill: Device Criticality Tiering

**Name**: device-criticality-tiering

**Description**: Categorizes devices as Crown Jewels vs Low Priority based on asset tags, data sensitivity, business impact, and network exposure.

**When to Use**:
- When prioritizing response actions
- When determining approval requirements
- When calculating blast radius severity
- During asset inventory refresh

**Steps**:
1. Retrieve asset metadata from inventory
2. Extract criticality signals from tags (e.g., `criticality: crown_jewel`)
3. Calculate criticality score from weighted factors:
   - Data sensitivity (40%): restricted/confidential/internal/public
   - Business impact (35%): critical/high/medium/low
   - Exposure level (15%): public/limited/internal
   - Environment (10%): production/staging/development
4. Determine criticality tier from score thresholds
5. Flag Crown Jewels for mandatory approval workflows
6. Return sorted priority order

**Inputs**:
- `affected_assets: List[Asset]` - Assets to prioritize
- `attack_graph: AttackGraph` - Graph for path analysis (optional)

**Outputs**:
- `crown_jewels: List[str]` - Crown Jewel asset IDs
- `priority_order: List[str]` - All assets in priority order
- Updated `Asset` objects with criticality scores

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| Databricks SQL | Asset inventory | Yes |
| AWS Tags API | Asset metadata | Optional |

**Guardrails**:
- Crown Jewel classification requires explicit markers OR high composite score
- Unknown assets default to medium priority (safe assumption)
- Criticality changes trigger audit log

**Approval Requirements**: None - classification only

**Cost/Latency Notes**:
- Local calculation: ~50ms
- With Databricks query: ~200ms
- No LLM costs

---

## Skill: Network Isolation

**Name**: network-isolation

**Description**: Isolates priority devices from the network using security group swaps, NACLs, or SSM-based host isolation with rollback capability.

**When to Use**:
- After attacks detected and assets prioritized
- When containing active threats
- When preventing lateral movement
- After human approval for Crown Jewels

**Steps**:
1. Create isolation action for each asset in priority order
2. Check guardrails (allow-list, rate limits, policies)
3. For Crown Jewels: request human approval and checkpoint state
4. Wait for approval (or auto-approve non-Crown Jewels in demo)
5. Execute isolation (asset-type specific):
   - **EC2 Instance**: Replace security group with quarantine SG
   - **Secrets Manager**: Apply restrictive resource policy, disable rotation
   - **IAM Role**: Attach deny-all inline policy
   - **NACL**: Add deny rules for asset
   - **SSM**: Configure host firewall via SSM command
6. Verify isolation success
7. Store rollback data for recovery
8. Write audit log

**Inputs**:
- `isolation_actions: List[IsolationAction]` - Planned actions
- `priority_order: List[str]` - Execution order
- `dry_run: bool` - If true, simulate only

**Outputs**:
- Updated `IsolationAction` objects with status/results
- `rollback_data` stored for each action
- Audit logs for each action

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| AWS EC2 API | Security group modification | Yes* |
| AWS VPC API | NACL rule creation | Yes* |
| AWS SSM | Host firewall commands | Optional |
| DynamoDB | Checkpoint storage | Optional |
*At least one isolation method required

**Guardrails**:
- **Action allow-list**: Only approved isolation methods
- **Rate limit**: Max 10 isolations per minute - **violations immediately block action** with `FAILED` status
- **Crown Jewel check**: Mandatory human approval (uses LangGraph interrupt)
- **Blast radius check**: Approval if > 70% blast radius
- **Confidence check**: Approval if confidence < 70%
- **Dry-run mode**: All modifications previewed
- **Rollback capability**: Original state stored

**Approval Requirements**:
- **Crown Jewel assets**: REQUIRED - cannot bypass
- **High blast radius (>70%)**: REQUIRED
- **Low confidence (<70%)**: REQUIRED
- **Standard assets**: Auto-approved

**Cost/Latency Notes**:
- Security group swap: ~500ms-2s
- NACL update: ~500ms-1s
- SSM command: ~2-5s (depends on host)
- Approval wait: 0-30 minutes

---

## Skill: Alerting and Mitigation Planning

**Name**: alerting-mitigation-planning

**Description**: Sends notifications to support team and generates LLM-powered mitigation plans with prioritized response steps.

**When to Use**:
- When incidents detected requiring notification
- When generating response playbooks
- When coordinating with SOC team
- When Crown Jewels require escalation

**Steps**:
1. Build incident context from state
2. Generate mitigation plan using LLM:
   - Input: Attack details, affected assets, vulnerabilities
   - Output: Prioritized steps with automation flags
3. Create notification message with:
   - Incident summary
   - Attack classification
   - Affected assets (Crown Jewels highlighted)
   - Blast radius assessment
   - Mitigation plan summary
4. Send notifications via configured channels
5. For Crown Jewel involvement: send approval request
6. Write notification audit log

**Inputs**:
- `incident: Incident` - Current incident
- `attacks: List[Attack]` - Detected attacks
- `affected_assets: List[Asset]` - Assets involved
- `attack_graph: AttackGraph` - For blast radius context

**Outputs**:
- `mitigation_plan: MitigationPlan` - Generated plan with steps
- `notifications_sent: List[Dict]` - Notification records
- Approval requests (if Crown Jewels involved)

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| Amazon Bedrock | Mitigation plan generation | Optional |
| AWS SNS | Notification delivery | Optional |
| Slack API | Team alerts | Optional |
| PagerDuty API | Escalation | Optional |

**Guardrails**:
- Notification rate limit: 50/minute
- PII redaction in all notifications
- Crown Jewel incidents trigger escalation
- Notification content validated

**Approval Requirements**: None for notifications, but notification of approval requirement for isolation

**Cost/Latency Notes**:
- LLM plan generation (Haiku): ~2-5s, ~$0.002
- SNS publish: ~100ms
- Slack webhook: ~200ms
- PagerDuty API: ~300ms

---

## Skill: Guardrails

**Name**: guardrails

**Description**: Enforces safety checks, policy compliance, and rate limits on all automated actions before execution.

**When to Use**:
- Before executing any isolation action
- Before sending notifications
- Before LLM calls (rate limiting)
- When validating action inputs

**Steps**:
1. **Action Allow-list Check**: Verify action type is permitted
2. **Blocked Action Check**: Reject dangerous actions (delete_logs, etc.)
3. **Crown Jewel Check**: Flag for approval if target is Crown Jewel
4. **Blast Radius Check**: Flag if blast radius > threshold
5. **Confidence Check**: Flag if confidence below threshold
6. **Rate Limit Check**: Verify within action-specific limits
7. **Dry-run Check**: Require approval for modifications in dry-run mode
8. Record all check results for audit

**Inputs**:
- `action: Dict` - Action to validate
- `context: Dict` - Additional context (thresholds, etc.)

**Outputs**:
- `result: PolicyResult` - ALLOWED/DENIED/REQUIRES_APPROVAL/WARNING
- `passed_rules: List[str]` - Rules that passed
- `failed_rules: List[str]` - Rules that failed with reasons

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| None | All checks are local | N/A |

**Guardrails** (meta - guardrails on guardrails):
- Fail-closed in strict mode (unknown = denied)
- Policy check history logged
- Custom rules can be added dynamically
- Rate limiter has cooldown periods

**Approval Requirements**: N/A - this skill determines approval requirements

**Cost/Latency Notes**:
- All checks local: ~10-50ms total
- No external API calls
- No LLM costs

---

## Skill: Human-in-the-Loop Approval

**Name**: human-approval

**Description**: Implements LangGraph interrupt mechanism for human oversight of high-risk actions. The graph pauses with a structured payload, persists state via checkpointer, and resumes with Command(resume=...) carrying approval decisions.

**When to Use**:
- When Crown Jewel assets are targeted for isolation
- When blast radius exceeds 70% of assets
- When classification confidence is below threshold
- When policy mandates human review

**Steps**:
1. **Check if interrupt required**:
   - Crown Jewel targeted → INTERRUPT
   - Blast radius > 70% → INTERRUPT
   - Confidence < threshold → INTERRUPT
   - Otherwise → auto-approve low-priority
2. **Build InterruptPayload** with:
   - Incident summary (type, priority, timeline)
   - Attack summary with MITRE ATT&CK mapping
   - Attack graph highlights (blast radius, crown jewels at risk)
   - Proposed isolation actions
   - Mitigation plan summary
   - Risk assessment
   - Timeout/escalation config
3. **Checkpoint state** via LangGraph checkpointer
4. **Call `interrupt(payload)`** to pause graph
5. **Wait for resume** with approval decisions
6. **On resume**:
   - Parse `ApprovalResumePayload` from `Command(resume=...)`
   - Apply decisions (APPROVE/REJECT/MODIFY) to actions
   - Record approver identity in audit log
7. **Continue pipeline** with approved actions

**Inputs**:
- `isolation_actions: List[IsolationAction]` - Actions pending approval
- `attack_graph: AttackGraph` - For blast radius calculation
- `incident: Incident` - Context for approver

**Outputs**:
- `InterruptPayload` - Structured data for approver
- Updated `IsolationAction` statuses (APPROVED/REJECTED)
- `Approval` records with approver identity
- Audit logs for the approval decision

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| LangGraph interrupt() | Pause graph execution | Yes |
| LangGraph Command(resume=) | Resume with decisions | Yes |
| MemorySaver | Local checkpointing | Yes (dev) |
| DynamoDB Checkpointer | AWS checkpointing | Optional (prod) |
| Postgres Checkpointer | Alt AWS checkpointing | Optional (prod) |
| Slack API | Send approval requests | Optional |

**Checkpointer Options**:
| Checkpointer | Latency | Environment | Package |
|--------------|---------|-------------|---------|
| MemorySaver | <1ms | Local/Dev | langgraph |
| DynamoDB | <10ms | AWS Prod | langgraph-checkpoint-dynamodb |
| PostgreSQL | <50ms | AWS Prod | langgraph-checkpoint-postgres |

**Guardrails**:
- Crown Jewel approval cannot be bypassed
- Approval timeout (default 30 min) triggers escalation
- Rejections logged with reason
- Modifications tracked in audit

**Approval Requirements**: This skill IS the approval mechanism

**Cost/Latency Notes**:
- Interrupt/checkpoint: ~1-10ms (depends on checkpointer)
- Approval wait: 0-30 minutes (human response time)
- Escalation on timeout: automatic notification
- Resume latency: ~10-100ms

**Demo/Test Mode**:
Set `simulate_approval=True` to auto-approve Crown Jewels without real interrupt:
```python
agent = create_agent(use_mocks=True, simulate_approval=True)
```

---

## Skill: Audit

**Name**: audit

**Description**: Writes comprehensive audit trail to Databricks Delta tables with hash chain for integrity verification.

**When to Use**:
- After every pipeline phase completion
- After every action (isolation, notification, etc.)
- When checkpointing state
- For compliance reporting

**Steps**:
1. Collect audit data from pipeline state
2. Create AuditLog entry with:
   - Action type and description
   - Actor (system/human/llm)
   - Input/output summaries
   - Timing and duration
   - Cost tracking (LLM tokens)
   - Success/error status
3. Calculate hash chain for integrity:
   - Include previous log hash
   - SHA-256 of key fields
4. Write to Databricks audit_logs table
5. Write incident record if complete

**Inputs**:
- `state: GraphState` - Current pipeline state
- `audit_logs: List[AuditLog]` - Logs to persist

**Outputs**:
- Persisted audit logs in Databricks
- Updated hash chain
- Incident record if pipeline complete

**Tools/APIs Used**:
| Tool | Purpose | Required |
|------|---------|----------|
| Databricks SQL | Write audit logs | Yes |
| Databricks SQL | Write incidents | Yes |

**Guardrails**:
- Audit logs are append-only (Delta property)
- Hash chain prevents tampering
- PII redacted before storage
- 365-day retention enforced

**Approval Requirements**: None - logging only

**Cost/Latency Notes**:
- Databricks write: ~100-300ms
- Hash calculation: ~1ms
- No LLM costs

---

## Skill Usage Examples

### Example: Run Full Pipeline

```python
from agentic_cyber_defense.agents import create_agent

# Create agent with all skills enabled
agent = create_agent(use_mocks=True, dry_run=False)

# Run with sample events
events = [
    {"id": "evt-001", "source": "guardduty", "event_type": "MaliciousIPCaller", ...}
]

result = await agent.run(events)

# Check results
print(f"Attacks detected: {len(result.attacks)}")
print(f"Crown Jewels at risk: {result.crown_jewels}")
print(f"Isolation actions: {len(result.isolation_actions)}")
```

### Example: Invoke Individual Skills

```python
from agentic_cyber_defense.agents.nodes import DetectClassifyNode, PrioritizeNode

# Attack identification
detect_node = DetectClassifyNode(llm_provider=llm)
state = await detect_node.execute(state)

# Device tiering
prioritize_node = PrioritizeNode()
state = await prioritize_node.execute(state)
```

---

## Skill Dependencies

```mermaid
graph LR
    ATK[Attack Identification] --> GRAPH[Attack Graph Building]
    GRAPH --> TIER[Device Criticality Tiering]
    TIER --> ISO[Network Isolation]
    TIER --> ALERT[Alerting & Mitigation]
    
    GUARD[Guardrails] --> ISO
    GUARD --> ALERT
    
    ISO --> AUDIT[Audit]
    ALERT --> AUDIT
```

---

## Support

For issues or questions about these skills, please open an issue on GitHub:
https://github.com/DatumGirl/agentic-cyber-defense/issues

**Maintainer**: [@DatumGirl](https://github.com/DatumGirl)
