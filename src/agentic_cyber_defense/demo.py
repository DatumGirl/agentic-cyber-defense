#!/usr/bin/env python3
"""
Demo script for the Agentic AI Cybersecurity Incident Response System.

This demo runs the full incident response pipeline using sample attack data
and mock adapters, requiring no cloud credentials.

The demo shows the LangGraph interrupt mechanism for human-in-the-loop approval:
1. Pipeline runs until Crown Jewel actions require approval
2. Graph pauses with interrupt() displaying the approval payload
3. Demo simulates approval decisions
4. Graph resumes with Command(resume=...) carrying the decisions
5. Pipeline completes with isolation actions

Usage:
    python -m agentic_cyber_defense.demo
    # or
    make demo
"""

import json
import asyncio
from datetime import datetime
from pathlib import Path
from typing import Optional

from .agents import IncidentResponseAgent, create_agent
from .models import (
    GraphState, 
    ApprovalResumePayload, 
    ActionApprovalDecision, 
    ActionDecision
)


def print_header(title: str):
    """Print a formatted section header."""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_subheader(title: str):
    """Print a formatted subsection header."""
    print(f"\n--- {title} ---")


def load_sample_events() -> list:
    """Load sample attack events from file or use defaults."""
    sample_file = Path(__file__).parent.parent.parent / "sample_data" / "attack_scenario.json"
    
    if sample_file.exists():
        with open(sample_file) as f:
            data = json.load(f)
            return data.get("events", [])
    
    # Default sample events
    return [
        {
            "id": "evt-001",
            "source": "guardduty",
            "event_type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
            "severity": 8.0,
            "timestamp": datetime.utcnow().isoformat(),
            "source_ip": "198.51.100.42",
            "destination_ip": "10.0.1.50",
            "account_id": "123456789012",
            "region": "us-east-1",
            "resource_id": "i-web-prod-001",
            "description": "API calls from known malicious IP address detected",
            "confidence": 0.92
        },
        {
            "id": "evt-002",
            "source": "vpc_flow_logs",
            "event_type": "LateralMovement:InternalReconnaissance",
            "severity": 7.5,
            "timestamp": datetime.utcnow().isoformat(),
            "source_ip": "10.0.1.50",
            "destination_ip": "10.0.2.100",
            "srcaddr": "10.0.1.50",
            "dstaddr": "10.0.2.100",
            "account_id": "123456789012",
            "region": "us-east-1",
            "resource_id": "i-db-prod-001",
            "description": "Unusual connection pattern to database server",
            "confidence": 0.85
        },
        {
            "id": "evt-003",
            "source": "guardduty",
            "event_type": "Exfiltration:S3/MaliciousIPCaller",
            "severity": 9.0,
            "timestamp": datetime.utcnow().isoformat(),
            "source_ip": "10.0.1.50",
            "destination_ip": "198.51.100.42",
            "account_id": "123456789012",
            "region": "us-east-1",
            "resource_id": "i-web-prod-001",
            "description": "Data exfiltration attempt detected",
            "confidence": 0.95
        }
    ]


def print_state_summary(state: GraphState):
    """Print a summary of the pipeline state."""
    print_header("INCIDENT RESPONSE RESULTS")
    
    # Run info
    print_subheader("Run Information")
    print(f"  Run ID: {state.run_id}")
    print(f"  Phase: {state.phase.value}")
    print(f"  Dry Run: {state.dry_run}")
    print(f"  Duration: {(state.completed_at - state.started_at).total_seconds():.2f}s" if state.completed_at else "In progress")
    
    # Events processed
    print_subheader("Events Processed")
    print(f"  Raw events: {len(state.raw_events)}")
    print(f"  Parsed events: {len(state.security_events)}")
    for event in state.security_events:
        print(f"    - {event.event_type} [{event.severity.value}] from {event.source.value}")
    
    # Attacks detected
    print_subheader("Attacks Detected")
    print(f"  Total attacks: {len(state.attacks)}")
    for attack in state.attacks:
        print(f"    - {attack.attack_type}")
        print(f"      Tactics: {', '.join(attack.get_tactic_names())}")
        print(f"      Severity: {attack.get_severity_label()} ({attack.severity_score}/10)")
        print(f"      Confidence: {attack.confidence_score:.0%}")
    
    # Incident
    if state.incident:
        print_subheader("Incident Created")
        print(f"  ID: {state.incident.incident_id}")
        print(f"  Type: {state.incident.incident_type}")
        print(f"  Priority: {state.incident.priority.upper()}")
        print(f"  Crown Jewels Involved: {state.incident.crown_jewel_involved}")
    
    # Attack graph
    if state.attack_graph:
        print_subheader("Attack Graph")
        print(f"  Nodes: {len(state.attack_graph.nodes)}")
        print(f"  Edges: {len(state.attack_graph.edges)}")
        print(f"  Blast Radius: {state.attack_graph.blast_radius_count} assets ({state.attack_graph.blast_radius_score:.0%})")
        print(f"  Crown Jewels at Risk: {len(state.attack_graph.crown_jewel_nodes)}")
        if state.attack_graph.critical_paths:
            print(f"  Critical Paths: {len(state.attack_graph.critical_paths)}")
    
    # Device prioritization
    print_subheader("Device Prioritization")
    print(f"  Crown Jewels: {len(state.crown_jewels)}")
    for cj in state.crown_jewels:
        print(f"    - {cj}")
    print(f"  Priority Order: {state.priority_order[:5]}{'...' if len(state.priority_order) > 5 else ''}")
    
    # Isolation actions
    print_subheader("Isolation Actions")
    print(f"  Total actions: {len(state.isolation_actions)}")
    for action in state.isolation_actions:
        status_icon = "✓" if action.success else "✗" if action.status.value == "failed" else "○"
        cj_marker = " [CROWN JEWEL]" if action.is_crown_jewel else ""
        print(f"    {status_icon} {action.target_asset_id}{cj_marker}")
        print(f"      Method: {action.method.value}")
        print(f"      Status: {action.status.value}")
        if action.requires_approval:
            print(f"      Requires Approval: Yes (approved by: {action.approved_by or 'pending'})")
    
    # Mitigation plan
    if state.mitigation_plan:
        print_subheader("Mitigation Plan")
        print(f"  Title: {state.mitigation_plan.title}")
        print(f"  Steps: {state.mitigation_plan.total_steps}")
        print(f"  Generated by: {state.mitigation_plan.generated_by}")
        for step in state.mitigation_plan.steps[:5]:
            auto_marker = " [AUTO]" if step.is_automated else ""
            print(f"    {step.step_number}. {step.title}{auto_marker}")
    
    # Notifications
    if state.notifications_sent:
        print_subheader("Notifications Sent")
        for notif in state.notifications_sent:
            print(f"    - {notif.get('channel', 'unknown')}: {notif.get('message_id', 'N/A')}")
    
    # Guardrail checks
    if state.guardrail_checks:
        print_subheader("Guardrail Checks")
        for check in state.guardrail_checks:
            print(f"    - Action: {check.get('action_id')}")
            print(f"      Result: {check.get('policy_result')}")
            if check.get('failed_rules'):
                print(f"      Failed: {check.get('failed_rules')}")
    
    # Cost and performance
    print_subheader("Cost and Performance")
    print(f"  LLM Tokens Used: {state.total_tokens_used}")
    print(f"  Estimated Cost: ${state.total_cost_usd:.4f}")
    print(f"  Audit Logs: {len(state.audit_logs)}")
    
    # Errors
    if state.errors:
        print_subheader("Errors")
        for error in state.errors:
            print(f"    - {error.get('error', 'Unknown error')}")
    
    print("\n" + "=" * 70)


def print_attack_graph_mermaid(state: GraphState):
    """Print the attack graph as Mermaid diagram."""
    if not state.attack_graph:
        return
    
    print_header("ATTACK GRAPH (Mermaid)")
    print(state.attack_graph.to_mermaid())


async def run_demo():
    """
    Run the demo showing the LangGraph interrupt mechanism.
    
    This demo demonstrates:
    1. Pipeline runs and detects Crown Jewel assets
    2. Graph calls interrupt() for human approval
    3. Simulated approval decisions are created
    4. Graph resumes with Command(resume=...) 
    5. Pipeline completes with approved isolations
    """
    print_header("AGENTIC AI CYBERSECURITY INCIDENT RESPONSE DEMO")
    print("\nThis demo simulates a data exfiltration attack scenario using")
    print("mock adapters (no real AWS/Databricks credentials required).")
    print("\nThe system will:")
    print("  1. Ingest security events from GuardDuty, CloudTrail, VPC Flow Logs")
    print("  2. Classify attacks using MITRE ATT&CK framework")
    print("  3. Build an attack graph showing lateral movement paths")
    print("  4. Prioritize assets (Crown Jewels vs Low Priority)")
    print("  5. Generate a mitigation plan")
    print("  6. Check guardrails and request approval for Crown Jewels")
    print("  7. ⏸️  PAUSE: LangGraph interrupt() for human approval")
    print("  8. ▶️  RESUME: Simulated approval with Command(resume=...)")
    print("  9. Execute approved isolation actions")
    print("  10. Send notifications")
    print("  11. Write audit trail with approver identity")
    
    # Load sample events
    print_subheader("Loading Sample Attack Data")
    events = load_sample_events()
    print(f"Loaded {len(events)} security events")
    
    # Create agent with mock adapters
    print_subheader("Initializing Incident Response Agent")
    agent = create_agent(use_mocks=True, dry_run=False)
    print("Agent initialized with mock adapters")
    print(f"Checkpointer: {type(agent.checkpointer).__name__}")
    
    # Run the pipeline
    print_subheader("Running Incident Response Pipeline")
    print("Processing...\n")
    
    state = await agent.run(events)
    
    # Print results
    print_state_summary(state)
    
    # Print attack graph
    print_attack_graph_mermaid(state)
    
    # Print approval audit trail
    if state.approvals:
        print_subheader("Approval Audit Trail")
        for approval in state.approvals:
            status_icon = "✓" if approval.is_approved() else "✗"
            print(f"  {status_icon} {approval.approval_id}")
            print(f"    Status: {approval.status.value}")
            print(f"    Approver: {approval.approved_by}")
            print(f"    Role: {approval.approver_role or 'N/A'}")
            print(f"    Reason: {approval.decision_reason}")
            print(f"    Time: {approval.decided_at.isoformat()}")
    
    # Print final status
    if state.phase.value == "completed":
        print("\n✓ Demo completed successfully!")
    else:
        print(f"\n✗ Demo ended with status: {state.phase.value}")
    
    return state


async def run_demo_with_interrupt():
    """
    Run the demo showing explicit interrupt and resume flow.
    
    This version explicitly demonstrates:
    1. First run - graph pauses at approval node
    2. Getting the interrupt state
    3. Building approval decisions
    4. Resuming with the decisions
    
    Note: The current mock implementation auto-approves to show the full flow.
    In production, the interrupt would truly pause and require external resume.
    """
    print_header("INTERRUPT/RESUME DEMO MODE")
    print("\nThis demo shows the LangGraph interrupt mechanism for")
    print("human-in-the-loop approval of Crown Jewel isolations.")
    
    # Load sample events
    print_subheader("Loading Sample Attack Data")
    events = load_sample_events()
    print(f"Loaded {len(events)} security events")
    
    # Create agent
    print_subheader("Initializing Agent with Checkpointing")
    agent = create_agent(use_mocks=True, dry_run=False)
    thread_id = f"demo-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
    print(f"Thread ID: {thread_id}")
    print(f"Checkpointer: {type(agent.checkpointer).__name__}")
    
    # First run - this will trigger interrupt for Crown Jewels
    print_subheader("Phase 1: Running Pipeline Until Approval Required")
    print("The pipeline will pause when Crown Jewel actions need approval...\n")
    
    state = await agent.run(events, thread_id=thread_id)
    
    # In a real scenario, we would check if the graph is interrupted
    # and show the interrupt payload to the user
    print_subheader("Phase 2: Simulating Human Approval")
    print("Creating approval decisions for pending Crown Jewel actions...")
    
    # Find pending Crown Jewel actions
    pending_cj_actions = [
        a for a in state.isolation_actions 
        if a.is_crown_jewel and a.status.value in ["pending_approval", "approved"]
    ]
    
    if pending_cj_actions:
        print(f"\nPending Crown Jewel actions: {len(pending_cj_actions)}")
        for action in pending_cj_actions:
            print(f"  - {action.target_asset_name or action.target_asset_id}")
        
        # Show what the approval payload would look like
        print("\n📋 Sample Approval Resume Payload:")
        sample_decisions = [
            ActionApprovalDecision(
                action_id=action.action_id,
                decision=ActionDecision.APPROVE,
                reason="Confirmed threat - immediate isolation required"
            )
            for action in pending_cj_actions
        ]
        
        sample_payload = ApprovalResumePayload(
            approver="security-analyst@example.com",
            approver_role="Senior Security Analyst",
            decisions=sample_decisions,
            overall_comment="Approved after reviewing attack graph and blast radius"
        )
        
        print(json.dumps(sample_payload.model_dump(), indent=2, default=str))
    
    # Print final results
    print_state_summary(state)
    print_attack_graph_mermaid(state)
    
    # Print approval audit
    if state.approvals:
        print_subheader("Approval Audit Trail")
        for approval in state.approvals:
            status_icon = "✓" if approval.is_approved() else "✗"
            print(f"  {status_icon} {approval.approval_id}")
            print(f"    Status: {approval.status.value}")
            print(f"    Approver: {approval.approved_by}")
            print(f"    Reason: {approval.decision_reason}")
    
    print("\n✓ Interrupt/Resume demo completed!")
    return state


def main():
    """Entry point for demo."""
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
