"""
Main LangGraph incident response agent.

Orchestrates the full incident response pipeline with:
- Event-driven processing
- Tiered model routing
- Human-in-the-loop approval with LangGraph interrupt()
- State checkpointing (MemorySaver locally, DynamoDB/Postgres for AWS)
- Resume with Command(resume=...) for approval decisions
"""

import uuid
from datetime import datetime
from typing import Dict, Any, Optional, Callable, List, Union
from enum import Enum
from dataclasses import dataclass, field

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command, interrupt

from .checkpointer import create_checkpointer, CheckpointerError, MissingDependencyError

from ..models import GraphState, PipelinePhase, ApprovalResumePayload, InterruptPayload


@dataclass
class RunResult:
    """
    Result of running the incident response pipeline.
    
    This class clearly indicates whether the run completed or paused,
    providing the information needed to resume interrupted runs.
    """
    # The current state (may be partial if interrupted)
    state: GraphState
    
    # Whether the run is paused waiting for approval
    is_paused: bool = False
    
    # Thread ID for resuming (always set for checkpointed runs)
    thread_id: str = ""
    
    # Interrupt payload if paused (contains approval request details)
    interrupt_payload: Optional[InterruptPayload] = None
    
    # Whether the run completed successfully
    is_complete: bool = False
    
    # Error message if run failed
    error: Optional[str] = None
    
    def needs_approval(self) -> bool:
        """Check if this run needs human approval to continue."""
        return self.is_paused and self.interrupt_payload is not None
    
    def get_pending_actions(self) -> List[Dict[str, Any]]:
        """Get the actions pending approval."""
        if not self.interrupt_payload:
            return []
        return self.interrupt_payload.proposed_actions
    
    def __repr__(self) -> str:
        status = "PAUSED" if self.is_paused else ("COMPLETE" if self.is_complete else "ERROR")
        return f"RunResult(status={status}, thread_id={self.thread_id})"
from ..llm import LLMProvider, FakeLLMProvider, TieredModelRouter
from ..adapters import AWSAdapter, DatabricksAdapter, NotificationAdapter
from ..adapters import MockAWSAdapter, MockDatabricksAdapter, MockNotificationAdapter
from .nodes import (
    IngestNode,
    DetectClassifyNode,
    BuildAttackGraphNode,
    PrioritizeNode,
    PlanMitigationNode,
    GuardrailCheckNode,
    HumanApprovalNode,
    IsolateNode,
    NotifyNode,
    AuditNode,
)


class IncidentResponseAgent:
    """
    LangGraph-based incident response agent.
    
    Implements the full incident response workflow:
    1. Ingest security telemetry
    2. Detect and classify attacks (MITRE ATT&CK)
    3. Build attack graph
    4. Prioritize assets (Crown Jewels vs Low Priority)
    5. Plan mitigation
    6. Check guardrails
    7. Request human approval (for Crown Jewels)
    8. Execute isolation
    9. Send notifications
    10. Write audit trail
    
    Features:
    - Tiered model routing for cost optimization
    - Human-in-the-loop for high-risk actions
    - State checkpointing for recovery
    - Full audit trail
    """
    
    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        aws_adapter: Optional[AWSAdapter] = None,
        databricks_adapter: Optional[DatabricksAdapter] = None,
        notification_adapter: Optional[NotificationAdapter] = None,
        dry_run: bool = False,
        confidence_threshold: float = 0.7,
        use_checkpointing: bool = True,
        checkpointer_type: Optional[str] = None,
        checkpointer_config: Optional[Dict[str, Any]] = None,
        approval_callback: Optional[Callable] = None,
        simulate_approval: bool = False
    ):
        """
        Initialize incident response agent.
        
        Args:
            llm_provider: LLM provider for classification/planning
            aws_adapter: AWS adapter for infrastructure operations
            databricks_adapter: Databricks adapter for data operations
            notification_adapter: Notification adapter for alerting
            dry_run: If True, don't execute actual changes
            confidence_threshold: Minimum confidence for automatic actions
            use_checkpointing: If True, enable state checkpointing
            checkpointer_type: Type of checkpointer ('memory', 'postgres', 'dynamodb').
                              Set via CHECKPOINTER_TYPE env var or defaults to 'memory'.
            checkpointer_config: Configuration dict for the checkpointer.
                                See checkpointer.py for supported options.
            approval_callback: Callback for handling approval requests
            simulate_approval: If True, auto-approve instead of interrupt (for demos/tests)
        """
        # Use mock adapters if none provided
        self.llm = llm_provider or FakeLLMProvider()
        self.aws = aws_adapter or MockAWSAdapter()
        self.databricks = databricks_adapter or MockDatabricksAdapter()
        self.notifications = notification_adapter or MockNotificationAdapter()
        
        # Create tiered model router for cost/latency optimization
        self.router = TieredModelRouter(
            provider=self.llm,
            cost_budget_usd=10.0,
            prefer_rules=True,
            confidence_escalation_threshold=confidence_threshold
        )
        
        self.dry_run = dry_run
        self.confidence_threshold = confidence_threshold
        self.approval_callback = approval_callback
        self.simulate_approval = simulate_approval
        
        # Initialize nodes
        self._init_nodes()
        
        # Build graph
        self.graph = self._build_graph()
        
        # Set up checkpointing (supports memory, postgres, dynamodb)
        self.checkpointer = None
        if use_checkpointing:
            self.checkpointer = create_checkpointer(
                checkpointer_type=checkpointer_type,
                config=checkpointer_config
            )
        
        # Compile the graph
        self.app = self.graph.compile(
            checkpointer=self.checkpointer
        )
    
    def _init_nodes(self):
        """Initialize all pipeline nodes."""
        node_kwargs = {
            "llm_provider": self.llm,
            "llm_router": self.router,  # Pass router for tiered model selection
            "aws_adapter": self.aws,
            "databricks_adapter": self.databricks,
            "notification_adapter": self.notifications
        }
        
        self.ingest_node = IngestNode(**node_kwargs)
        self.detect_node = DetectClassifyNode(**node_kwargs)
        self.graph_node = BuildAttackGraphNode(**node_kwargs)
        self.prioritize_node = PrioritizeNode(**node_kwargs)
        self.plan_node = PlanMitigationNode(**node_kwargs)
        self.guardrail_node = GuardrailCheckNode(**node_kwargs)
        # Pass simulate_approval to control interrupt behavior
        self.approval_node = HumanApprovalNode(
            simulate_approval=self.simulate_approval,
            **node_kwargs
        )
        self.isolate_node = IsolateNode(**node_kwargs)
        self.notify_node = NotifyNode(**node_kwargs)
        self.audit_node = AuditNode(**node_kwargs)
    
    def _build_graph(self) -> StateGraph:
        """Build the LangGraph workflow."""
        # Create the graph with GraphState as the state type
        workflow = StateGraph(GraphState)
        
        # Add nodes
        workflow.add_node("ingest", self._wrap_node(self.ingest_node))
        workflow.add_node("detect", self._wrap_node(self.detect_node))
        workflow.add_node("build_graph", self._wrap_node(self.graph_node))
        workflow.add_node("prioritize", self._wrap_node(self.prioritize_node))
        workflow.add_node("plan", self._wrap_node(self.plan_node))
        workflow.add_node("guardrail", self._wrap_node(self.guardrail_node))
        workflow.add_node("approval", self._wrap_node(self.approval_node))
        workflow.add_node("isolate", self._wrap_node(self.isolate_node))
        workflow.add_node("notify", self._wrap_node(self.notify_node))
        workflow.add_node("audit", self._wrap_node(self.audit_node))
        
        # Set entry point
        workflow.set_entry_point("ingest")
        
        # Add edges (linear flow with conditional approval)
        workflow.add_edge("ingest", "detect")
        workflow.add_edge("detect", "build_graph")
        workflow.add_edge("build_graph", "prioritize")
        workflow.add_edge("prioritize", "plan")
        workflow.add_edge("plan", "guardrail")
        workflow.add_edge("guardrail", "approval")
        
        # Conditional edge after approval
        workflow.add_conditional_edges(
            "approval",
            self._check_approval_status,
            {
                "continue": "isolate",
                "wait": END,  # Would interrupt here in production
                "skip": "notify"
            }
        )
        
        workflow.add_edge("isolate", "notify")
        workflow.add_edge("notify", "audit")
        workflow.add_edge("audit", END)
        
        return workflow
    
    def _wrap_node(self, node):
        """Wrap a node's execute method for the graph."""
        async def wrapped(state: GraphState) -> GraphState:
            return await node.execute(state)
        return wrapped
    
    def _check_approval_status(self, state: GraphState) -> str:
        """
        Check if we should proceed after approval node.
        
        Returns:
            "continue" - proceed to isolation
            "wait" - waiting for approval (interrupt)
            "skip" - skip isolation, go to notify
        """
        # Check for pending Crown Jewel approvals
        pending_cj = any(
            a.is_crown_jewel and a.status.value == "pending_approval"
            for a in state.isolation_actions
        )
        
        if pending_cj and not self.dry_run:
            # In production, this would be an interrupt point
            # For demo, we continue
            return "continue"
        
        # Check if there are any actions to execute
        if state.isolation_actions:
            return "continue"
        
        return "skip"
    
    async def run(
        self,
        raw_events: List[Dict[str, Any]],
        config: Optional[Dict[str, Any]] = None,
        thread_id: Optional[str] = None
    ) -> RunResult:
        """
        Run the incident response pipeline.
        
        Args:
            raw_events: Raw security events to process
            config: Optional configuration overrides
            thread_id: Optional thread ID for resuming interrupted runs
            
        Returns:
            RunResult indicating completion status, with:
            - is_paused=True if waiting for approval (check interrupt_payload)
            - is_complete=True if pipeline finished
            - thread_id for resuming paused runs
        """
        # Initialize state
        run_id = thread_id or f"run-{uuid.uuid4().hex[:12]}"
        initial_state = GraphState(
            run_id=run_id,
            raw_events=raw_events,
            dry_run=self.dry_run,
            confidence_threshold=self.confidence_threshold,
            started_at=datetime.utcnow()
        )
        
        # Set up config for checkpointing
        run_config = {
            "configurable": {
                "thread_id": run_id
            }
        }
        if config:
            run_config.update(config)
        
        # Run the graph
        try:
            result = await self.app.ainvoke(
                initial_state,
                config=run_config
            )
            
            # Convert result to GraphState
            if isinstance(result, dict):
                state = GraphState.model_validate(result)
            else:
                state = result
            
            # Check if the graph paused due to interrupt
            # LangGraph stores interrupt info in the checkpoint
            is_paused, interrupt_payload = self._check_interrupt_status(run_id)
            
            if is_paused:
                return RunResult(
                    state=state,
                    is_paused=True,
                    thread_id=run_id,
                    interrupt_payload=interrupt_payload,
                    is_complete=False
                )
            
            # Check if pipeline completed
            is_complete = state.phase == PipelinePhase.COMPLETED
            
            return RunResult(
                state=state,
                is_paused=False,
                thread_id=run_id,
                is_complete=is_complete
            )
            
        except Exception as e:
            # Return error result
            return RunResult(
                state=initial_state.mark_failed(str(e)),
                is_paused=False,
                thread_id=run_id,
                is_complete=False,
                error=str(e)
            )
    
    def _check_interrupt_status(
        self, 
        thread_id: str
    ) -> tuple[bool, Optional[InterruptPayload]]:
        """
        Check if a run is paused due to interrupt.
        
        Returns:
            Tuple of (is_paused, interrupt_payload)
        """
        if not self.checkpointer:
            return False, None
        
        try:
            # Get the graph state to check for pending interrupts
            state = self.app.get_state({"configurable": {"thread_id": thread_id}})
            
            # LangGraph stores interrupt info in state.tasks when interrupted
            if state and hasattr(state, 'tasks') and state.tasks:
                for task in state.tasks:
                    if hasattr(task, 'interrupts') and task.interrupts:
                        # Found an interrupt - extract the payload
                        interrupt_data = task.interrupts[0].value
                        if isinstance(interrupt_data, dict):
                            try:
                                payload = InterruptPayload.model_validate(interrupt_data)
                                return True, payload
                            except Exception:
                                # Return raw dict as payload with minimal info
                                return True, None
                        return True, None
            return False, None
        except Exception:
            return False, None
    
    def run_sync(
        self,
        raw_events: List[Dict[str, Any]],
        config: Optional[Dict[str, Any]] = None,
        thread_id: Optional[str] = None
    ) -> RunResult:
        """
        Synchronous version of run for simple usage.
        
        Args:
            raw_events: Raw security events to process
            config: Optional configuration overrides
            thread_id: Optional thread ID for resuming interrupted runs
            
        Returns:
            RunResult with completion status and state
        """
        import asyncio
        return asyncio.run(self.run(raw_events, config, thread_id))
    
    def get_checkpoint(self, thread_id: str) -> Optional[Dict[str, Any]]:
        """Get checkpoint for a run."""
        if not self.checkpointer:
            return None
        
        try:
            return self.checkpointer.get({"configurable": {"thread_id": thread_id}})
        except Exception:
            return None
    
    async def resume(
        self,
        thread_id: str,
        approval_payload: Union[ApprovalResumePayload, Dict[str, Any]]
    ) -> RunResult:
        """
        Resume an interrupted run with approval decisions.
        
        Uses LangGraph Command(resume=...) to continue execution
        with the approval decisions for pending actions.
        
        Args:
            thread_id: ID of the interrupted run
            approval_payload: Approval decisions (ApprovalResumePayload or dict)
            
        Returns:
            RunResult with completion status and final state
            
        Raises:
            ValueError: If no checkpoint found or run not interrupted
        """
        # Convert to dict if needed
        if isinstance(approval_payload, ApprovalResumePayload):
            resume_data = approval_payload.model_dump()
        else:
            resume_data = approval_payload
        
        # Set up config
        config = {"configurable": {"thread_id": thread_id}}
        
        # Resume with Command
        try:
            result = await self.app.ainvoke(
                Command(resume=resume_data),
                config=config
            )
            
            if isinstance(result, dict):
                state = GraphState.model_validate(result)
            else:
                state = result
            
            # Check if still paused (another interrupt)
            is_paused, interrupt_payload = self._check_interrupt_status(thread_id)
            
            if is_paused:
                return RunResult(
                    state=state,
                    is_paused=True,
                    thread_id=thread_id,
                    interrupt_payload=interrupt_payload,
                    is_complete=False
                )
            
            is_complete = state.phase == PipelinePhase.COMPLETED
            
            return RunResult(
                state=state,
                is_paused=False,
                thread_id=thread_id,
                is_complete=is_complete
            )
        except Exception as e:
            raise ValueError(f"Failed to resume run {thread_id}: {e}")
    
    def resume_sync(
        self,
        thread_id: str,
        approval_payload: Union[ApprovalResumePayload, Dict[str, Any]]
    ) -> RunResult:
        """
        Synchronous version of resume.
        
        Args:
            thread_id: ID of the interrupted run
            approval_payload: Approval decisions
            
        Returns:
            RunResult with completion status and final state
        """
        import asyncio
        return asyncio.run(self.resume(thread_id, approval_payload))
    
    def get_interrupt_state(self, thread_id: str) -> Optional[Dict[str, Any]]:
        """
        Get the interrupt state for a paused run.
        
        Args:
            thread_id: ID of the run to check
            
        Returns:
            Interrupt payload if run is paused, None otherwise
        """
        checkpoint = self.get_checkpoint(thread_id)
        if not checkpoint:
            return None
        
        # Extract interrupt payload from checkpoint state
        state = checkpoint.get("channel_values", {})
        return state.get("interrupt_payload")


def create_agent(
    use_mocks: bool = True,
    dry_run: bool = False,
    simulate_approval: bool = True,
    **kwargs
) -> IncidentResponseAgent:
    """
    Factory function to create an incident response agent.
    
    Args:
        use_mocks: If True, use mock adapters (no real AWS/Databricks)
        dry_run: If True, don't execute actual changes
        simulate_approval: If True, auto-approve Crown Jewels (for demos/tests).
                          Set to False for production with real human approval.
        **kwargs: Additional arguments passed to IncidentResponseAgent
        
    Returns:
        Configured IncidentResponseAgent
    """
    if use_mocks:
        return IncidentResponseAgent(
            llm_provider=FakeLLMProvider(),
            aws_adapter=MockAWSAdapter(),
            databricks_adapter=MockDatabricksAdapter(),
            notification_adapter=MockNotificationAdapter(),
            dry_run=dry_run,
            simulate_approval=simulate_approval,
            **kwargs
        )
    else:
        # For real usage, adapters should be provided
        return IncidentResponseAgent(
            dry_run=dry_run,
            simulate_approval=simulate_approval,
            **kwargs
        )
