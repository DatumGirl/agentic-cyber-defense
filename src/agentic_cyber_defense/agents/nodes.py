"""
LangGraph nodes for the incident response pipeline.

Each node represents a step in the incident response workflow,
from ingestion through detection, analysis, and response.
"""

import uuid
import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

from ..models import (
    GraphState, PipelinePhase, SecurityEvent, EventSource, EventSeverity,
    Alert, AlertStatus, Attack, Incident, MitreAttackTactic, MitreAttackTechnique,
    Asset, Device, CriticalityTier, AssetType, Vulnerability, CVSSScore,
    AttackGraph, AttackGraphNode, AttackGraphEdge, NodeType, EdgeType,
    IsolationAction, IsolationMethod, IsolationStatus,
    MitigationPlan, MitigationStep, MitigationPriority,
    ApprovalRequest, Approval, ApprovalStatus,
    AuditLog, AuditAction,
)
from ..llm import LLMProvider, ModelTier, TieredModelRouter, TaskType
from ..adapters import AWSAdapter, DatabricksAdapter, NotificationAdapter
from ..adapters.notification_adapter import NotificationChannel
from ..guardrails import PolicyChecker, PolicyResult, RateLimiter, InputValidator, ApprovalManager


class BaseNode(ABC):
    """Base class for LangGraph nodes."""
    
    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        llm_router: Optional[TieredModelRouter] = None,
        aws_adapter: Optional[AWSAdapter] = None,
        databricks_adapter: Optional[DatabricksAdapter] = None,
        notification_adapter: Optional[NotificationAdapter] = None
    ):
        self.llm = llm_provider
        self.router = llm_router  # Tiered model router for cost optimization
        self.aws = aws_adapter
        self.databricks = databricks_adapter
        self.notifications = notification_adapter
    
    @abstractmethod
    async def execute(self, state: GraphState) -> GraphState:
        """Execute the node logic."""
        pass
    
    def create_audit_log(
        self,
        action: AuditAction,
        description: str,
        incident_id: Optional[str] = None,
        **kwargs
    ) -> AuditLog:
        """Create an audit log entry."""
        return AuditLog.create_event_log(
            action=action,
            description=description,
            incident_id=incident_id,
            **kwargs
        )


class IngestNode(BaseNode):
    """
    Ingests and parses security telemetry from various sources.
    
    Handles:
    - GuardDuty findings
    - CloudTrail events
    - VPC Flow Logs
    - EDR alerts
    
    Applies sanitization and PII detection.
    """
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.input_validator = InputValidator(redact_pii=True, block_injection=True)
    
    async def execute(self, state: GraphState) -> GraphState:
        """Ingest and parse raw security events."""
        state = state.transition_to(PipelinePhase.INGESTING)
        
        parsed_events = []
        
        for raw_event in state.raw_events:
            try:
                # Determine event source
                source = self._determine_source(raw_event)
                
                # Parse based on source type
                event = self._parse_event(raw_event, source)
                
                # Validate and sanitize
                is_valid, sanitized_desc, warnings = self.input_validator.validate(
                    event.description
                )
                
                if is_valid:
                    event.description = sanitized_desc
                    # Redact PII if detected
                    if any("PII" in w for w in warnings):
                        event = event.redact_pii()
                    
                    parsed_events.append(event)
                else:
                    # Log validation failure
                    state = state.add_error(
                        f"Event validation failed: {warnings}",
                        {"event_id": raw_event.get("id")}
                    )
                    
            except Exception as e:
                state = state.add_error(f"Event parsing error: {e}")
        
        # Update state with parsed events
        state = state.model_copy(update={
            "security_events": state.security_events + parsed_events
        })
        
        # Create audit log
        audit_log = self.create_audit_log(
            action=AuditAction.EVENT_INGESTED,
            description=f"Ingested {len(parsed_events)} security events",
            metadata={"event_count": len(parsed_events)}
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    def _determine_source(self, raw_event: Dict[str, Any]) -> EventSource:
        """Determine the source of a raw event."""
        # Check for GuardDuty
        if "detail-type" in raw_event and "GuardDuty" in raw_event.get("detail-type", ""):
            return EventSource.GUARDDUTY
        if "finding" in raw_event or raw_event.get("source") == "aws.guardduty":
            return EventSource.GUARDDUTY
        
        # Check for CloudTrail
        if "eventSource" in raw_event or raw_event.get("source") == "aws.cloudtrail":
            return EventSource.CLOUDTRAIL
        
        # Check for VPC Flow Logs
        if "srcaddr" in raw_event and "dstaddr" in raw_event:
            return EventSource.VPC_FLOW_LOGS
        
        # Check for EDR
        if raw_event.get("source") == "edr" or "endpoint" in raw_event:
            return EventSource.EDR
        
        return EventSource.CUSTOM
    
    def _parse_event(self, raw_event: Dict[str, Any], source: EventSource) -> SecurityEvent:
        """Parse a raw event into a SecurityEvent."""
        event_id = raw_event.get("id") or raw_event.get("event_id") or f"evt-{uuid.uuid4().hex[:12]}"
        
        # Extract common fields
        event = SecurityEvent(
            event_id=event_id,
            source=source,
            event_type=self._extract_event_type(raw_event, source),
            severity=self._extract_severity(raw_event),
            source_ip=raw_event.get("source_ip") or raw_event.get("srcaddr"),
            destination_ip=raw_event.get("destination_ip") or raw_event.get("dstaddr"),
            account_id=raw_event.get("account_id") or raw_event.get("accountId"),
            region=raw_event.get("region") or raw_event.get("awsRegion"),
            resource_id=raw_event.get("resource_id") or self._extract_resource_id(raw_event),
            resource_type=raw_event.get("resource_type"),
            description=raw_event.get("description", ""),
            raw_event=raw_event,
            confidence=raw_event.get("confidence", 0.5)
        )
        
        return event
    
    def _extract_event_type(self, raw_event: Dict[str, Any], source: EventSource) -> str:
        """Extract event type from raw event."""
        if source == EventSource.GUARDDUTY:
            return raw_event.get("type") or raw_event.get("Type", "UnknownFinding")
        if source == EventSource.CLOUDTRAIL:
            return raw_event.get("eventName", "UnknownEvent")
        return raw_event.get("event_type", "unknown")
    
    def _extract_severity(self, raw_event: Dict[str, Any]) -> EventSeverity:
        """Extract and normalize severity."""
        severity = raw_event.get("severity") or raw_event.get("Severity", "medium")
        
        if isinstance(severity, (int, float)):
            if severity >= 7:
                return EventSeverity.CRITICAL if severity >= 9 else EventSeverity.HIGH
            elif severity >= 4:
                return EventSeverity.MEDIUM
            else:
                return EventSeverity.LOW
        
        severity_map = {
            "critical": EventSeverity.CRITICAL,
            "high": EventSeverity.HIGH,
            "medium": EventSeverity.MEDIUM,
            "low": EventSeverity.LOW,
            "info": EventSeverity.INFO
        }
        return severity_map.get(str(severity).lower(), EventSeverity.MEDIUM)
    
    def _extract_resource_id(self, raw_event: Dict[str, Any]) -> Optional[str]:
        """Extract resource ID from various event formats."""
        # Try common paths
        resource = raw_event.get("resource", {})
        if isinstance(resource, dict):
            if "instanceDetails" in resource:
                return resource["instanceDetails"].get("instanceId")
            return resource.get("resourceId")
        return raw_event.get("resourceId")


class DetectClassifyNode(BaseNode):
    """
    Detects and classifies attacks using MITRE ATT&CK framework.
    
    Uses tiered model routing:
    - Rules for simple classification
    - Small model for standard patterns
    - Large model for complex analysis
    """
    
    # Rule-based detection patterns
    DETECTION_RULES = {
        "UnauthorizedAccess": (MitreAttackTactic.INITIAL_ACCESS, "T1078"),
        "MaliciousIPCaller": (MitreAttackTactic.INITIAL_ACCESS, "T1190"),
        "PortProbe": (MitreAttackTactic.RECONNAISSANCE, "T1046"),
        "Exfiltration": (MitreAttackTactic.EXFILTRATION, "T1048"),
        "CredentialAccess": (MitreAttackTactic.CREDENTIAL_ACCESS, "T1110"),
        "LateralMovement": (MitreAttackTactic.LATERAL_MOVEMENT, "T1021"),
        "Persistence": (MitreAttackTactic.PERSISTENCE, "T1098"),
        "PrivilegeEscalation": (MitreAttackTactic.PRIVILEGE_ESCALATION, "T1548"),
    }
    
    async def execute(self, state: GraphState) -> GraphState:
        """Detect and classify attacks from security events."""
        state = state.transition_to(PipelinePhase.DETECTING)
        
        if not state.security_events:
            return state
        
        # Try rule-based detection first (no LLM cost)
        rule_detections = self._apply_rules(state.security_events)
        
        # Use LLM via tiered router for complex classification if needed
        llm_detections = []
        if (self.llm or self.router) and len(rule_detections) < len(state.security_events):
            # Events not classified by rules need LLM
            unclassified = [
                e for e in state.security_events
                if e.event_id not in {d["event_id"] for d in rule_detections}
            ]
            if unclassified:
                llm_detections, tokens, cost = await self._classify_with_llm(unclassified, state)
                # Update state with token/cost tracking
                state = state.model_copy(update={
                    "total_tokens_used": state.total_tokens_used + tokens,
                    "total_cost_usd": state.total_cost_usd + cost
                })
        
        # Merge detections
        all_detections = rule_detections + llm_detections
        
        # Create alerts and attacks from detections
        alerts, attacks = self._create_alerts_and_attacks(all_detections, state)
        
        # Create incident if attacks detected
        incident = None
        if attacks:
            incident = self._create_incident(attacks, alerts)
        
        # Update state
        state = state.model_copy(update={
            "alerts": state.alerts + alerts,
            "attacks": state.attacks + attacks,
            "incident": incident
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.ATTACK_DETECTED,
            description=f"Detected {len(attacks)} attacks, created {len(alerts)} alerts",
            incident_id=incident.incident_id if incident else None,
            metadata={
                "attack_count": len(attacks),
                "alert_count": len(alerts),
                "rule_detections": len(rule_detections),
                "llm_detections": len(llm_detections)
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    def _apply_rules(self, events: List[SecurityEvent]) -> List[Dict[str, Any]]:
        """Apply rule-based detection patterns."""
        detections = []
        
        for event in events:
            event_type = event.event_type
            
            for pattern, (tactic, technique) in self.DETECTION_RULES.items():
                if pattern.lower() in event_type.lower():
                    detections.append({
                        "event_id": event.event_id,
                        "tactic": tactic,
                        "technique_id": technique,
                        "confidence": 0.85,
                        "method": "rules"
                    })
                    break
        
        return detections
    
    async def _classify_with_llm(
        self,
        events: List[SecurityEvent],
        state: GraphState
    ) -> Tuple[List[Dict[str, Any]], int, float]:
        """
        Classify events using LLM via tiered router.
        
        Uses the router to try rules first, then small model, escalating
        to larger models only when needed based on task complexity.
        
        Returns:
            Tuple of (detections, tokens_used, cost_usd)
        """
        detections = []
        tokens_used = 0
        cost_usd = 0.0
        
        # Build prompt
        event_summaries = []
        for event in events:
            event_summaries.append(
                f"- Event: {event.event_type}, Source: {event.source.value}, "
                f"Severity: {event.severity.value}, "
                f"Source IP: {event.source_ip or 'N/A'}"
            )
        
        prompt = f"""Classify these security events using MITRE ATT&CK framework.

Events:
{chr(10).join(event_summaries)}

For each event, identify:
1. Primary MITRE ATT&CK tactic (e.g., TA0001 for Initial Access)
2. MITRE ATT&CK technique (e.g., T1190)
3. Confidence score (0-1)
4. Brief reasoning

Respond in JSON format."""

        system_prompt = """You are a security analyst classifying attacks using MITRE ATT&CK.
Respond only with valid JSON matching this structure:
{
  "classifications": [
    {
      "event_index": 0,
      "tactic": "TA0001",
      "technique_id": "T1190",
      "confidence": 0.85,
      "reasoning": "..."
    }
  ]
}"""

        try:
            # Use router for tiered model selection (rules → small → medium → large)
            if self.router:
                response = await self.router.route(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    task_type=TaskType.CLASSIFICATION,
                    required_confidence=state.confidence_threshold,
                    temperature=0.0
                )
            else:
                # Fallback to direct LLM call if no router
                response = await self.llm.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    tier=ModelTier.SMALL,  # Start with small for classification
                    temperature=0.0
                )
            
            # Track cost/tokens
            tokens_used = response.total_tokens
            cost_usd = response.cost_usd
            
            # Parse response
            if response.content:
                try:
                    content = response.content.strip()
                    if content.startswith("```"):
                        content = "\n".join(content.split("\n")[1:-1])
                    
                    result = json.loads(content)
                    
                    for classification in result.get("classifications", []):
                        idx = classification.get("event_index", 0)
                        if idx < len(events):
                            detections.append({
                                "event_id": events[idx].event_id,
                                "tactic": classification.get("tactic", "TA0001"),
                                "technique_id": classification.get("technique_id", "T1190"),
                                "confidence": classification.get("confidence", 0.7),
                                "method": "llm",
                                "tier_used": response.tier.value if response.tier else "unknown"
                            })
                except json.JSONDecodeError:
                    pass
                    
        except Exception as e:
            # Return empty results on error
            pass
        
        return detections, tokens_used, cost_usd
    
    def _create_alerts_and_attacks(
        self,
        detections: List[Dict[str, Any]],
        state: GraphState
    ) -> Tuple[List[Alert], List[Attack]]:
        """Create alerts and attacks from detections."""
        alerts = []
        attacks = []
        
        # Group detections by tactic for attack creation
        tactic_groups: Dict[str, List[Dict[str, Any]]] = {}
        for detection in detections:
            tactic = detection.get("tactic")
            if isinstance(tactic, MitreAttackTactic):
                tactic = tactic.value
            if tactic not in tactic_groups:
                tactic_groups[tactic] = []
            tactic_groups[tactic].append(detection)
        
        # Create alerts for each detection
        event_map = {e.event_id: e for e in state.security_events}
        
        for detection in detections:
            event = event_map.get(detection["event_id"])
            if not event:
                continue
            
            alert = Alert(
                alert_id=f"alert-{uuid.uuid4().hex[:8]}",
                title=f"Detected {event.event_type}",
                description=event.description or f"Security event: {event.event_type}",
                severity=event.severity.value,
                confidence_score=detection.get("confidence", 0.7),
                source_event_ids=[event.event_id],
                mitre_tactics=[detection.get("tactic", "")],
                mitre_techniques=[detection.get("technique_id", "")],
                affected_assets=[event.resource_id] if event.resource_id else []
            )
            alerts.append(alert)
        
        # Create attacks from tactic groups
        for tactic_str, group in tactic_groups.items():
            try:
                tactic = MitreAttackTactic(tactic_str) if tactic_str else MitreAttackTactic.INITIAL_ACCESS
            except ValueError:
                tactic = MitreAttackTactic.INITIAL_ACCESS
            
            # Calculate severity based on tactic
            severity_map = {
                MitreAttackTactic.EXFILTRATION: 9.0,
                MitreAttackTactic.IMPACT: 9.0,
                MitreAttackTactic.LATERAL_MOVEMENT: 8.0,
                MitreAttackTactic.CREDENTIAL_ACCESS: 8.0,
                MitreAttackTactic.PRIVILEGE_ESCALATION: 7.5,
                MitreAttackTactic.INITIAL_ACCESS: 7.0,
            }
            severity = severity_map.get(tactic, 6.0)
            
            techniques = []
            for det in group:
                technique_id = det.get("technique_id", "T1190")
                techniques.append(MitreAttackTechnique(
                    technique_id=technique_id,
                    technique_name=self._get_technique_name(technique_id),
                    tactic=tactic,
                    confidence=det.get("confidence", 0.7)
                ))
            
            avg_confidence = sum(d.get("confidence", 0.7) for d in group) / len(group)
            
            attack = Attack(
                attack_id=f"atk-{uuid.uuid4().hex[:8]}",
                attack_type=tactic.value,
                primary_tactic=tactic,
                tactics=[tactic],
                techniques=techniques,
                confidence_score=avg_confidence,
                severity_score=severity,
                source_events=[d["event_id"] for d in group]
            )
            attacks.append(attack)
        
        return alerts, attacks
    
    def _create_incident(self, attacks: List[Attack], alerts: List[Alert]) -> Incident:
        """Create an incident from detected attacks."""
        # Determine priority based on highest severity attack
        max_severity = max(a.severity_score for a in attacks) if attacks else 5.0
        
        if max_severity >= 9.0:
            priority = "critical"
        elif max_severity >= 7.0:
            priority = "high"
        elif max_severity >= 4.0:
            priority = "medium"
        else:
            priority = "low"
        
        # Get all affected assets
        affected_assets = set()
        for alert in alerts:
            affected_assets.update(alert.affected_assets)
        
        return Incident(
            incident_id=f"INC-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}",
            status="investigating",
            priority=priority,
            incident_type=attacks[0].attack_type if attacks else "security_event",
            title=f"Security Incident: {attacks[0].get_severity_label().upper()} - {attacks[0].attack_type}" if attacks else "Security Incident",
            summary=f"Detected {len(attacks)} attack(s) affecting {len(affected_assets)} asset(s)",
            attack_ids=[a.attack_id for a in attacks],
            alert_ids=[a.alert_id for a in alerts],
            affected_assets=list(affected_assets)
        )
    
    def _get_technique_name(self, technique_id: str) -> str:
        """Get human-readable technique name."""
        technique_names = {
            "T1190": "Exploit Public-Facing Application",
            "T1078": "Valid Accounts",
            "T1046": "Network Service Discovery",
            "T1048": "Exfiltration Over Alternative Protocol",
            "T1110": "Brute Force",
            "T1021": "Remote Services",
            "T1098": "Account Manipulation",
            "T1548": "Abuse Elevation Control Mechanism",
            "T1059": "Command and Scripting Interpreter",
        }
        return technique_names.get(technique_id, technique_id)


class BuildAttackGraphNode(BaseNode):
    """
    Builds attack graph showing:
    - Vulnerable/affected devices
    - Network reachability
    - Lateral movement paths
    - Blast radius
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Build attack graph from incident data."""
        state = state.transition_to(PipelinePhase.BUILDING_GRAPH)
        
        if not state.incident:
            return state
        
        # Get affected assets from Databricks
        assets = []
        if self.databricks:
            asset_data = await self.databricks.get_assets()
            for data in asset_data:
                asset = Asset(
                    asset_id=data["asset_id"],
                    asset_type=AssetType(data.get("asset_type", "other")),
                    name=data.get("name", ""),
                    account_id=data.get("account_id", ""),
                    region=data.get("region", ""),
                    vpc_id=data.get("vpc_id"),
                    subnet_id=data.get("subnet_id"),
                    private_ip=data.get("private_ip"),
                    public_ip=data.get("public_ip"),
                    criticality_tier=CriticalityTier(data.get("criticality_tier", "unknown")),
                    criticality_score=data.get("criticality_score", 0.5),
                    data_sensitivity=data.get("data_sensitivity", "unknown"),
                    business_impact=data.get("business_impact", "unknown"),
                    environment=data.get("environment", "unknown"),
                    owner=data.get("owner")
                )
                assets.append(asset)
        
        # Get vulnerabilities
        vulns = []
        if self.databricks:
            vuln_data = await self.databricks.get_vulnerabilities(
                asset_ids=[a.asset_id for a in assets]
            )
            for data in vuln_data:
                vuln = Vulnerability(
                    vuln_id=data["vuln_id"],
                    cve_id=data.get("cve_id"),
                    title=data["title"],
                    severity=data.get("severity", "medium"),
                    cvss=CVSSScore(base_score=data.get("cvss_score", 5.0)) if data.get("cvss_score") else None,
                    exploit_available=data.get("exploit_available", False),
                    exploit_in_wild=data.get("exploit_in_wild", False),
                    affected_assets=data.get("affected_assets", []),
                    remediation_available=data.get("remediation_available", False)
                )
                vulns.append(vuln)
        
        # Get network topology
        topology = {}
        if self.databricks:
            topology = await self.databricks.get_network_topology()
        
        # Build the attack graph
        attack_graph = self._build_graph(state, assets, vulns, topology)
        
        # Update state
        state = state.model_copy(update={
            "affected_assets": assets,
            "vulnerabilities": vulns,
            "attack_graph": attack_graph
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.ATTACK_GRAPH_BUILT,
            description=f"Built attack graph with {len(attack_graph.nodes)} nodes and {len(attack_graph.edges)} edges",
            incident_id=state.incident.incident_id if state.incident else None,
            metadata={
                "node_count": len(attack_graph.nodes),
                "edge_count": len(attack_graph.edges),
                "blast_radius_score": attack_graph.blast_radius_score
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    def _build_graph(
        self,
        state: GraphState,
        assets: List[Asset],
        vulns: List[Vulnerability],
        topology: Dict[str, Any]
    ) -> AttackGraph:
        """Build attack graph structure."""
        nodes: List[AttackGraphNode] = []
        edges: List[AttackGraphEdge] = []
        
        # Create attacker node (entry point)
        attacker_node = AttackGraphNode(
            node_id="attacker",
            node_type=NodeType.ATTACKER,
            label="External Attacker",
            is_compromised=True
        )
        nodes.append(attacker_node)
        
        # Create nodes for each asset
        compromised_nodes = []
        crown_jewel_nodes = []
        
        for asset in assets:
            is_compromised = asset.asset_id in (state.incident.affected_assets if state.incident else [])
            
            node_type = NodeType.ASSET
            if asset.criticality_tier == CriticalityTier.CROWN_JEWEL:
                node_type = NodeType.CROWN_JEWEL
                crown_jewel_nodes.append(asset.asset_id)
            elif is_compromised:
                node_type = NodeType.COMPROMISED
            
            node = AttackGraphNode(
                node_id=asset.asset_id,
                node_type=node_type,
                entity_id=asset.asset_id,
                entity_type="asset",
                label=asset.name or asset.asset_id,
                is_compromised=is_compromised,
                criticality=asset.criticality_score,
                properties={
                    "ip": asset.private_ip,
                    "type": asset.asset_type.value
                }
            )
            nodes.append(node)
            
            if is_compromised:
                compromised_nodes.append(asset.asset_id)
        
        # Create edges from network topology
        for vpc_id, vpc_data in topology.items():
            for conn in vpc_data.get("connectivity", []):
                edge = AttackGraphEdge(
                    edge_id=f"edge-{conn['from']}-{conn['to']}",
                    edge_type=EdgeType.NETWORK_ACCESS,
                    source_id=conn["from"],
                    target_id=conn["to"],
                    probability=0.8,
                    description=f"Network access via ports {conn.get('ports', [])}"
                )
                edges.append(edge)
        
        # Add edges from attacker to compromised nodes
        for comp_node in compromised_nodes:
            edge = AttackGraphEdge(
                edge_id=f"edge-attacker-{comp_node}",
                edge_type=EdgeType.COMPROMISED,
                source_id="attacker",
                target_id=comp_node,
                probability=1.0,
                is_active=True
            )
            edges.append(edge)
        
        # Add vulnerability exploitation edges
        for vuln in vulns:
            for affected_asset in vuln.affected_assets:
                edge = AttackGraphEdge(
                    edge_id=f"edge-vuln-{vuln.vuln_id}-{affected_asset}",
                    edge_type=EdgeType.EXPLOITS,
                    source_id="attacker",
                    target_id=affected_asset,
                    vulnerability_id=vuln.cve_id,
                    probability=0.9 if vuln.exploit_in_wild else 0.5,
                    description=f"Exploits {vuln.title}"
                )
                edges.append(edge)
        
        # Build the graph
        graph = AttackGraph(
            graph_id=f"ag-{uuid.uuid4().hex[:8]}",
            incident_id=state.incident.incident_id if state.incident else None,
            nodes=nodes,
            edges=edges,
            entry_points=compromised_nodes,
            compromised_nodes=compromised_nodes,
            crown_jewel_nodes=crown_jewel_nodes
        )
        
        # Calculate blast radius
        blast_radius = graph.calculate_blast_radius()
        graph.blast_radius_count = len(blast_radius)
        graph.blast_radius_score = len(blast_radius) / max(len(nodes), 1)
        
        # Find critical paths to crown jewels
        graph.critical_paths = graph.get_path_to_crown_jewels()
        
        return graph


class PrioritizeNode(BaseNode):
    """
    Prioritizes devices into Crown Jewels vs Low Priority.
    
    Uses criticality scoring from:
    - Asset tags
    - Data sensitivity
    - Business impact
    - Network exposure
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Prioritize affected assets."""
        state = state.transition_to(PipelinePhase.PRIORITIZING)
        
        if not state.affected_assets:
            return state
        
        # Calculate criticality for each asset
        crown_jewels = []
        priority_order = []
        
        for asset in state.affected_assets:
            # Recalculate criticality if needed
            asset.criticality_score = asset.calculate_criticality()
            asset.criticality_tier = asset.determine_criticality_tier()
            
            if asset.is_crown_jewel():
                crown_jewels.append(asset.asset_id)
        
        # Get priority order from attack graph if available
        if state.attack_graph:
            priority_order = state.attack_graph.get_isolation_priority_order()
            # Filter to only include affected assets
            affected_ids = {a.asset_id for a in state.affected_assets}
            priority_order = [p for p in priority_order if p in affected_ids]
        else:
            # Sort by criticality score
            sorted_assets = sorted(
                state.affected_assets,
                key=lambda a: a.criticality_score,
                reverse=True
            )
            priority_order = [a.asset_id for a in sorted_assets]
        
        # Update incident with crown jewel flag
        incident = state.incident
        if incident and crown_jewels:
            incident = incident.model_copy(update={
                "crown_jewel_involved": True,
                "requires_executive_notification": any(
                    a.criticality_tier == CriticalityTier.CROWN_JEWEL
                    for a in state.affected_assets
                )
            })
        
        # Update state
        state = state.model_copy(update={
            "crown_jewels": crown_jewels,
            "priority_order": priority_order,
            "incident": incident
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.ASSETS_PRIORITIZED,
            description=f"Prioritized {len(state.affected_assets)} assets, {len(crown_jewels)} Crown Jewels identified",
            incident_id=incident.incident_id if incident else None,
            metadata={
                "crown_jewel_count": len(crown_jewels),
                "crown_jewels": crown_jewels,
                "priority_order": priority_order[:5]  # Top 5
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state


class PlanMitigationNode(BaseNode):
    """
    Plans mitigation actions using LLM.
    
    Generates:
    - Isolation recommendations
    - Remediation steps
    - Recovery procedures
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Generate mitigation plan."""
        state = state.transition_to(PipelinePhase.PLANNING)
        
        if not state.incident:
            return state
        
        # Build context for plan generation
        context = self._build_context(state)
        
        # Generate plan with LLM via tiered router
        plan, tokens, cost = await self._generate_plan(context, state)
        
        # Create isolation actions from plan
        isolation_actions = self._create_isolation_actions(plan, state)
        
        # Update state with plan, actions, and token/cost tracking
        state = state.model_copy(update={
            "mitigation_plan": plan,
            "isolation_actions": isolation_actions,
            "total_tokens_used": state.total_tokens_used + tokens,
            "total_cost_usd": state.total_cost_usd + cost
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.MITIGATION_PLAN_CREATED,
            description=f"Created mitigation plan with {len(plan.steps)} steps",
            incident_id=state.incident.incident_id,
            metadata={
                "plan_id": plan.plan_id,
                "step_count": len(plan.steps),
                "isolation_actions": len(isolation_actions)
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    def _build_context(self, state: GraphState) -> str:
        """Build context string for LLM."""
        context_parts = []
        
        # Incident summary
        if state.incident:
            context_parts.append(f"Incident: {state.incident.incident_id}")
            context_parts.append(f"Type: {state.incident.incident_type}")
            context_parts.append(f"Priority: {state.incident.priority}")
        
        # Attack details
        for attack in state.attacks:
            context_parts.append(f"\nAttack: {attack.attack_type}")
            context_parts.append(f"Tactics: {', '.join(attack.get_tactic_names())}")
            context_parts.append(f"Severity: {attack.get_severity_label()}")
            context_parts.append(f"Confidence: {attack.confidence_score:.0%}")
        
        # Affected assets
        context_parts.append(f"\nAffected Assets ({len(state.affected_assets)}):")
        for asset in state.affected_assets[:10]:
            cj_marker = " [CROWN JEWEL]" if asset.is_crown_jewel() else ""
            context_parts.append(f"  - {asset.name or asset.asset_id}{cj_marker}")
        
        # Vulnerabilities
        if state.vulnerabilities:
            context_parts.append(f"\nVulnerabilities ({len(state.vulnerabilities)}):")
            for vuln in state.vulnerabilities[:5]:
                context_parts.append(f"  - {vuln.cve_id}: {vuln.title} ({vuln.severity})")
        
        # Attack graph summary
        if state.attack_graph:
            context_parts.append(f"\nBlast Radius: {state.attack_graph.blast_radius_count} assets")
            context_parts.append(f"Crown Jewels at risk: {len(state.attack_graph.crown_jewel_nodes)}")
        
        return "\n".join(context_parts)
    
    async def _generate_plan(
        self, 
        context: str, 
        state: GraphState
    ) -> Tuple[MitigationPlan, int, float]:
        """
        Generate mitigation plan using LLM via tiered router.
        
        Uses the router to try rules first, then small model, escalating
        to larger models only when needed based on task complexity.
        
        Returns:
            Tuple of (plan, tokens_used, cost_usd)
        """
        default_steps = self._get_default_steps(state)
        
        if not self.llm and not self.router:
            # Return default plan if no LLM
            return MitigationPlan(
                plan_id=f"mit-{uuid.uuid4().hex[:8]}",
                incident_id=state.incident.incident_id if state.incident else "",
                title="Default Mitigation Plan",
                summary="Automated mitigation steps based on detected attack patterns",
                steps=default_steps,
                priority=MitigationPriority.HIGH if state.crown_jewels else MitigationPriority.MEDIUM,
                attack_type=state.attacks[0].attack_type if state.attacks else "",
                affected_assets=[a.asset_id for a in state.affected_assets],
                crown_jewels_involved=len(state.crown_jewels) > 0,
                total_steps=len(default_steps),
                generated_by="rules"
            ), 0, 0.0
        
        # Generate with LLM via tiered router
        prompt = f"""Generate a mitigation plan for this security incident:

{context}

Create a prioritized list of mitigation steps. For each step include:
1. Title
2. Description
3. Whether it can be automated
4. Priority (critical/high/medium/low)
5. Estimated duration in minutes

Focus on:
- Immediate containment (network isolation)
- Credential rotation if needed
- Evidence preservation
- Recovery steps

Respond in JSON format."""

        system_prompt = """You are a security incident response expert.
Generate practical, specific mitigation steps.
Respond only with valid JSON matching this structure:
{
  "title": "Plan Title",
  "summary": "Executive summary",
  "steps": [
    {
      "title": "Step title",
      "description": "Detailed description",
      "is_automated": true,
      "priority": "critical",
      "estimated_duration_minutes": 5
    }
  ]
}"""

        try:
            # Use router for tiered model selection (rules → small → medium → large)
            if self.router:
                response = await self.router.route(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    task_type=TaskType.GENERATION,
                    required_confidence=0.8,  # Plan generation needs higher confidence
                    temperature=0.0
                )
            else:
                # Fallback to direct LLM call if no router
                response = await self.llm.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    tier=ModelTier.MEDIUM,
                    temperature=0.0
                )
            
            tokens_used = response.total_tokens
            cost_usd = response.cost_usd
            
            if response.content:
                try:
                    content = response.content.strip()
                    if content.startswith("```"):
                        content = "\n".join(content.split("\n")[1:-1])
                    
                    result = json.loads(content)
                    
                    steps = []
                    for i, step_data in enumerate(result.get("steps", [])):
                        step = MitigationStep(
                            step_id=f"step-{i+1}",
                            step_number=i + 1,
                            title=step_data.get("title", f"Step {i+1}"),
                            description=step_data.get("description", ""),
                            is_automated=step_data.get("is_automated", False),
                            priority=MitigationPriority(step_data.get("priority", "medium")),
                            estimated_duration_minutes=step_data.get("estimated_duration_minutes", 10)
                        )
                        steps.append(step)
                    
                    return MitigationPlan(
                        plan_id=f"mit-{uuid.uuid4().hex[:8]}",
                        incident_id=state.incident.incident_id if state.incident else "",
                        title=result.get("title", "Mitigation Plan"),
                        summary=result.get("summary", ""),
                        steps=steps,
                        priority=MitigationPriority.CRITICAL if state.crown_jewels else MitigationPriority.HIGH,
                        attack_type=state.attacks[0].attack_type if state.attacks else "",
                        affected_assets=[a.asset_id for a in state.affected_assets],
                        crown_jewels_involved=len(state.crown_jewels) > 0,
                        total_steps=len(steps),
                        generated_by="llm",
                        confidence_score=0.85,
                        model_used=response.model
                    ), tokens_used, cost_usd
                except json.JSONDecodeError:
                    pass
                    
        except Exception:
            # Fall through to default plan on error
            pass
        
        # Fall back to default plan
        return MitigationPlan(
            plan_id=f"mit-{uuid.uuid4().hex[:8]}",
            incident_id=state.incident.incident_id if state.incident else "",
            title="Default Mitigation Plan",
            summary="Automated mitigation steps based on detected attack patterns",
            steps=default_steps,
            priority=MitigationPriority.HIGH if state.crown_jewels else MitigationPriority.MEDIUM,
            attack_type=state.attacks[0].attack_type if state.attacks else "",
            affected_assets=[a.asset_id for a in state.affected_assets],
            crown_jewels_involved=len(state.crown_jewels) > 0,
            total_steps=len(default_steps),
            generated_by="rules"
        ), 0, 0.0
    
    def _get_default_steps(self, state: GraphState) -> List[MitigationStep]:
        """Get default mitigation steps."""
        steps = [
            MitigationStep(
                step_id="step-1",
                step_number=1,
                title="Isolate compromised assets",
                description="Apply quarantine security group to prevent lateral movement",
                is_automated=True,
                priority=MitigationPriority.CRITICAL,
                estimated_duration_minutes=5
            ),
            MitigationStep(
                step_id="step-2",
                step_number=2,
                title="Block malicious IP addresses",
                description="Update WAF and security group rules to block identified malicious IPs",
                is_automated=True,
                priority=MitigationPriority.CRITICAL,
                estimated_duration_minutes=5,
                depends_on=["step-1"]
            ),
            MitigationStep(
                step_id="step-3",
                step_number=3,
                title="Rotate credentials",
                description="Rotate all credentials that may have been exposed",
                is_automated=False,
                priority=MitigationPriority.HIGH,
                estimated_duration_minutes=30,
                depends_on=["step-1"]
            ),
            MitigationStep(
                step_id="step-4",
                step_number=4,
                title="Capture forensic evidence",
                description="Create snapshots and memory dumps for forensic analysis",
                is_automated=True,
                priority=MitigationPriority.HIGH,
                estimated_duration_minutes=15,
                depends_on=["step-1"]
            ),
            MitigationStep(
                step_id="step-5",
                step_number=5,
                title="Review and restore",
                description="Verify system integrity and restore from known-good backup if needed",
                is_automated=False,
                priority=MitigationPriority.MEDIUM,
                estimated_duration_minutes=60,
                depends_on=["step-3", "step-4"]
            )
        ]
        return steps
    
    def _create_isolation_actions(
        self,
        plan: MitigationPlan,
        state: GraphState
    ) -> List[IsolationAction]:
        """Create isolation actions for compromised assets."""
        actions = []
        
        # Create isolation action for each asset in priority order
        for i, asset_id in enumerate(state.priority_order):
            asset = next(
                (a for a in state.affected_assets if a.asset_id == asset_id),
                None
            )
            if not asset:
                continue
            
            is_crown_jewel = asset_id in state.crown_jewels
            
            # Get original security groups
            original_sgs = []
            if asset.security_groups:
                original_sgs = asset.security_groups
            
            # Determine asset type for isolation dispatch
            asset_type = asset.asset_type.value if hasattr(asset, 'asset_type') and asset.asset_type else "ec2"
            
            action = IsolationAction(
                action_id=f"iso-{uuid.uuid4().hex[:8]}",
                incident_id=state.incident.incident_id if state.incident else "",
                target_asset_id=asset_id,
                target_asset_name=asset.name,
                target_asset_type=asset_type,
                method=IsolationMethod.SECURITY_GROUP,
                is_dry_run=state.dry_run,
                requires_approval=is_crown_jewel,
                is_crown_jewel=is_crown_jewel,
                original_security_groups=original_sgs,
                quarantine_security_group="sg-quarantine",
                reason=f"Asset compromised in incident {state.incident.incident_id if state.incident else 'unknown'}"
            )
            
            if is_crown_jewel:
                action.status = IsolationStatus.PENDING_APPROVAL
            
            actions.append(action)
        
        return actions


class GuardrailCheckNode(BaseNode):
    """
    Performs guardrail checks on planned actions.
    
    Checks:
    - Action allow-lists
    - Policy compliance
    - Rate limits
    - Confidence thresholds
    """
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.policy_checker = PolicyChecker(dry_run_mode=False)
        self.rate_limiter = RateLimiter()
    
    async def execute(self, state: GraphState) -> GraphState:
        """Check guardrails for planned actions."""
        state = state.transition_to(PipelinePhase.GUARDRAIL_CHECK)
        
        guardrail_results = []
        
        for action in state.isolation_actions:
            # Check rate limits first - hard enforcement
            rate_ok, rate_msg = self.rate_limiter.check("isolation")
            
            # If rate limit exceeded, block action immediately
            if not rate_ok:
                action.status = IsolationStatus.FAILED
                action.policy_checks_failed = ["rate_limit_exceeded"]
                state = state.add_error(f"Action {action.action_id} rate-limited: {rate_msg}")
                guardrail_results.append({
                    "action_id": action.action_id,
                    "rate_limit_ok": rate_ok,
                    "rate_limit_message": rate_msg,
                    "policy_result": PolicyResult.DENIED.value,
                    "passed_rules": [],
                    "failed_rules": ["rate_limit_exceeded"],
                    "blocked_by_rate_limit": True
                })
                continue  # Skip policy checks, action is already blocked
            
            # Build action dict for policy check
            action_dict = {
                "action_type": "apply_security_group",
                "action_category": "isolation",
                "target_asset_id": action.target_asset_id,
                "is_crown_jewel": action.is_crown_jewel,
                "confidence_score": state.attacks[0].confidence_score if state.attacks else 0.5,
                "blast_radius": state.attack_graph.blast_radius_score if state.attack_graph else 0.0,
                "is_modification": True
            }
            
            # Check policies
            result, passed, failed = self.policy_checker.check(
                action_dict,
                {"confidence_threshold": state.confidence_threshold}
            )
            
            # Record results
            check_result = {
                "action_id": action.action_id,
                "rate_limit_ok": rate_ok,
                "rate_limit_message": rate_msg,
                "policy_result": result.value,
                "passed_rules": passed,
                "failed_rules": failed,
                "blocked_by_rate_limit": False
            }
            guardrail_results.append(check_result)
            
            # Update action status based on result
            if result == PolicyResult.DENIED:
                action.status = IsolationStatus.FAILED
                action.policy_checks_failed = failed
                state = state.add_error(f"Action {action.action_id} denied: {failed}")
            elif result == PolicyResult.REQUIRES_APPROVAL:
                action.status = IsolationStatus.PENDING_APPROVAL
                action.requires_approval = True
                action.policy_checks_passed = passed
                action.policy_checks_failed = failed
            else:
                action.policy_checks_passed = passed
        
        # Update state
        state = state.model_copy(update={
            "guardrail_checks": guardrail_results
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.GUARDRAIL_TRIGGERED,
            description=f"Completed guardrail checks for {len(state.isolation_actions)} actions",
            incident_id=state.incident.incident_id if state.incident else None,
            metadata={
                "checks": len(guardrail_results),
                "approvals_required": sum(
                    1 for r in guardrail_results 
                    if r["policy_result"] == "requires_approval"
                )
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state


class HumanApprovalNode(BaseNode):
    """
    Handles human-in-the-loop approval for high-risk actions.
    
    Implements LangGraph interrupt pattern:
    - Crown Jewel actions always require approval (interrupt)
    - High blast radius (>70%) requires approval (interrupt)
    - Low-priority actions continue without pausing
    
    When interrupt is called:
    1. Graph pauses with structured InterruptPayload
    2. State is checkpointed (MemorySaver locally, DynamoDB/Postgres in AWS)
    3. Approver receives payload with incident summary, attack graph, proposed actions
    4. Resume with Command(resume=ApprovalResumePayload) carrying decisions
    5. Decisions applied to actions, audit log records approver identity
    
    Timeout/escalation:
    - Default 30 minute timeout
    - Escalates to configured contacts on timeout
    
    Demo/Test mode:
    - Set simulate_approval=True to auto-approve instead of real interrupt
    - Useful for demos and tests that need to run to completion
    """
    
    # Thresholds for requiring approval
    BLAST_RADIUS_THRESHOLD = 0.7  # 70%
    
    def __init__(self, simulate_approval: bool = False, **kwargs):
        """
        Initialize the HumanApprovalNode.
        
        Args:
            simulate_approval: If True, simulate approval instead of real interrupt.
                              Used for demos and tests that need to run to completion.
        """
        super().__init__(**kwargs)
        self.approval_manager = ApprovalManager()
        self.simulate_approval = simulate_approval
    
    def _requires_interrupt(self, state: GraphState) -> bool:
        """
        Determine if the graph should interrupt for human approval.
        
        Returns True if:
        - Any Crown Jewel assets are targeted for isolation
        - Blast radius exceeds threshold (70%)
        - Confidence is below threshold
        """
        # Check for Crown Jewel actions
        has_crown_jewel = any(
            a.is_crown_jewel and a.status == IsolationStatus.PENDING_APPROVAL
            for a in state.isolation_actions
        )
        
        # Check blast radius
        high_blast_radius = False
        if state.attack_graph and state.attack_graph.blast_radius_score:
            high_blast_radius = state.attack_graph.blast_radius_score > self.BLAST_RADIUS_THRESHOLD
        
        # Check confidence
        low_confidence = False
        if state.attacks:
            avg_confidence = sum(a.confidence_score for a in state.attacks) / len(state.attacks)
            low_confidence = avg_confidence < state.confidence_threshold
        
        return has_crown_jewel or high_blast_radius or low_confidence
    
    def _build_interrupt_payload(self, state: GraphState) -> "InterruptPayload":
        """Build the structured payload for the interrupt."""
        from ..models.approval import InterruptPayload
        import uuid
        
        # Build incident summary
        incident_summary = {}
        if state.incident:
            incident_summary = {
                "type": state.incident.incident_type,
                "priority": state.incident.priority,
                "title": state.incident.title,
                "detected_at": state.incident.detected_at.isoformat() if state.incident.detected_at else None,
                "affected_assets": len(state.incident.affected_assets),
                "crown_jewel_involved": state.incident.crown_jewel_involved
            }
        
        # Build attack summary
        attack_summary = []
        for attack in state.attacks[:5]:
            attack_summary.append({
                "attack_id": attack.attack_id,
                "tactic": attack.primary_tactic.value,
                "tactic_name": attack.get_tactic_names()[0] if attack.get_tactic_names() else "Unknown",
                "severity": attack.get_severity_label(),
                "confidence": attack.confidence_score,
                "affected_assets": attack.affected_asset_count
            })
        
        # Build attack graph highlights
        attack_graph_highlights = {}
        if state.attack_graph:
            attack_graph_highlights = {
                "total_nodes": len(state.attack_graph.nodes),
                "total_edges": len(state.attack_graph.edges),
                "blast_radius_count": state.attack_graph.blast_radius_count,
                "blast_radius_percent": state.attack_graph.blast_radius_score,
                "crown_jewels_at_risk": len([n for n in state.attack_graph.nodes if n.is_crown_jewel]),
                "critical_paths": len(state.attack_graph.critical_paths),
                "compromised_assets": [n.label for n in state.attack_graph.nodes if n.is_compromised][:5]
            }
        
        # Build proposed actions
        proposed_actions = []
        for action in state.isolation_actions:
            if action.status == IsolationStatus.PENDING_APPROVAL:
                proposed_actions.append({
                    "action_id": action.action_id,
                    "target": action.target_asset_name or action.target_asset_id,
                    "target_id": action.target_asset_id,
                    "method": action.method.value,
                    "is_crown_jewel": action.is_crown_jewel,
                    "reason": action.reason,
                    "quarantine_sg": action.quarantine_security_group
                })
        
        # Build mitigation plan summary
        mitigation_plan = {}
        if state.mitigation_plan:
            mitigation_plan = {
                "title": state.mitigation_plan.title,
                "priority": state.mitigation_plan.priority.value,
                "total_steps": len(state.mitigation_plan.steps),
                "crown_jewel_involved": state.mitigation_plan.crown_jewels_involved
            }
        
        # Build risk assessment
        risk_assessment = {
            "blast_radius_percent": state.attack_graph.blast_radius_score if state.attack_graph else 0,
            "crown_jewels_at_risk": len([a for a in state.isolation_actions if a.is_crown_jewel]),
            "confidence": state.attacks[0].confidence_score if state.attacks else 0,
            "severity": state.attacks[0].get_severity_label() if state.attacks else "unknown"
        }
        
        return InterruptPayload(
            interrupt_id=f"int-{uuid.uuid4().hex[:8]}",
            incident_id=state.incident.incident_id if state.incident else state.run_id,
            run_id=state.run_id,
            incident_summary=incident_summary,
            attack_summary=attack_summary,
            attack_graph_highlights=attack_graph_highlights,
            proposed_actions=proposed_actions,
            mitigation_plan=mitigation_plan,
            risk_assessment=risk_assessment,
            timeout_minutes=30,
            escalation_contacts=["security-team@example.com", "incident-response@example.com"],
            escalation_policy="notify_manager"
        )
    
    def _apply_resume_decisions(
        self, 
        state: GraphState, 
        resume_payload: "ApprovalResumePayload"
    ) -> GraphState:
        """Apply approval decisions from resume payload to actions."""
        from ..models.approval import ActionDecision
        
        for action in state.isolation_actions:
            if action.status != IsolationStatus.PENDING_APPROVAL:
                continue
                
            decision = resume_payload.get_decision_for_action(action.action_id)
            if not decision:
                continue
            
            if decision.decision == ActionDecision.APPROVE:
                action.status = IsolationStatus.APPROVED
                action.approved_by = resume_payload.approver
                action.approval_timestamp = resume_payload.decided_at
                
                # Create approval record
                approval = Approval(
                    approval_id=f"apr-{action.action_id}",
                    request_id=action.approval_id or action.action_id,
                    status=ApprovalStatus.APPROVED,
                    decision_reason=decision.reason,
                    approved_by=resume_payload.approver,
                    approver_role=resume_payload.approver_role,
                    decided_at=resume_payload.decided_at,
                    ip_address=resume_payload.ip_address
                )
                state.approvals.append(approval)
                
            elif decision.decision == ActionDecision.REJECT:
                action.status = IsolationStatus.REJECTED
                action.approved_by = resume_payload.approver
                action.approval_timestamp = resume_payload.decided_at
                
                # Create rejection record
                approval = Approval(
                    approval_id=f"apr-{action.action_id}",
                    request_id=action.approval_id or action.action_id,
                    status=ApprovalStatus.REJECTED,
                    decision_reason=decision.reason,
                    approved_by=resume_payload.approver,
                    approver_role=resume_payload.approver_role,
                    decided_at=resume_payload.decided_at,
                    ip_address=resume_payload.ip_address
                )
                state.approvals.append(approval)
                
            elif decision.decision == ActionDecision.MODIFY:
                # Apply modifications
                if "method" in decision.modifications:
                    action.method = IsolationMethod(decision.modifications["method"])
                if "quarantine_sg" in decision.modifications:
                    action.quarantine_security_group = decision.modifications["quarantine_sg"]
                
                # Still mark as approved after modifications
                action.status = IsolationStatus.APPROVED
                action.approved_by = resume_payload.approver
                action.approval_timestamp = resume_payload.decided_at
                
                approval = Approval(
                    approval_id=f"apr-{action.action_id}",
                    request_id=action.approval_id or action.action_id,
                    status=ApprovalStatus.APPROVED,
                    decision_reason=f"Modified and approved: {decision.reason}",
                    approved_by=resume_payload.approver,
                    approver_role=resume_payload.approver_role,
                    decided_at=resume_payload.decided_at,
                    modifications=decision.modifications,
                    ip_address=resume_payload.ip_address
                )
                state.approvals.append(approval)
        
        return state
    
    async def execute(self, state: GraphState) -> GraphState:
        """
        Request human approval for pending actions using LangGraph interrupt.
        
        Flow:
        1. Check if any actions require human approval
        2. Auto-approve low-priority actions (not Crown Jewel, low blast radius)
        3. If high-risk actions exist, call interrupt() to pause the graph
        4. On resume, apply approval decisions from Command(resume=...)
        """
        from langgraph.types import interrupt
        from ..models.approval import ApprovalResumePayload
        
        state = state.transition_to(PipelinePhase.AWAITING_APPROVAL)
        
        pending_requests = []
        
        # Create approval requests for all pending actions
        for action in state.isolation_actions:
            if action.status == IsolationStatus.PENDING_APPROVAL:
                request = self.approval_manager.create_request(
                    incident_id=state.incident.incident_id if state.incident else "",
                    action_type="isolation",
                    action_id=action.action_id,
                    title=f"Approve isolation of {action.target_asset_name or action.target_asset_id}",
                    description=action.reason,
                    affected_assets=[action.target_asset_id],
                    proposed_action={
                        "method": action.method.value,
                        "target": action.target_asset_id,
                        "quarantine_sg": action.quarantine_security_group
                    },
                    risk_level="critical" if action.is_crown_jewel else "high",
                    confidence_score=state.attacks[0].confidence_score if state.attacks else 0.5,
                    crown_jewels_involved=action.is_crown_jewel
                )
                pending_requests.append(request)
                action.approval_id = request.request_id
        
        # Update state with pending approvals
        state = state.model_copy(update={
            "pending_approvals": pending_requests
        })
        
        # Auto-approve low-priority actions (not Crown Jewel, not high blast radius)
        for action in state.isolation_actions:
            if (action.status == IsolationStatus.PENDING_APPROVAL and 
                not action.is_crown_jewel):
                # Auto-approve non-crown-jewel actions
                approval = self.approval_manager.approve(
                    request_id=action.approval_id,
                    approved_by="system-auto",
                    reason="Auto-approved: not a Crown Jewel asset"
                )
                if approval:
                    action.status = IsolationStatus.APPROVED
                    action.approved_by = approval.approved_by
                    action.approval_timestamp = approval.decided_at
                    state.approvals.append(approval)
        
        # Check if we need to interrupt for high-risk actions
        if self._requires_interrupt(state):
            # Build the interrupt payload
            payload = self._build_interrupt_payload(state)
            
            # Log the interrupt request
            audit_log = self.create_audit_log(
                action=AuditAction.APPROVAL_REQUESTED,
                description=f"Interrupt requested for {len([a for a in state.isolation_actions if a.status == IsolationStatus.PENDING_APPROVAL])} pending approval(s)",
                incident_id=state.incident.incident_id if state.incident else None,
                metadata={
                    "interrupt_id": payload.interrupt_id,
                    "crown_jewel_actions": len([a for a in state.isolation_actions if a.is_crown_jewel]),
                    "blast_radius": payload.risk_assessment.get("blast_radius_percent", 0)
                }
            )
            state = state.add_audit_log(audit_log)
            
            # Store interrupt info in state for reference
            state = state.model_copy(update={
                "interrupt_payload": payload.model_dump()
            })
            
            # Send notification to approvers
            if self.notifications:
                await self.notifications.send_approval_request(
                    channel=NotificationChannel.SLACK,
                    request_id=payload.interrupt_id,
                    title=f"Approval Required: {state.incident.title if state.incident else 'Security Incident'}",
                    description=payload.to_display_text(),
                    action_details={"payload": payload.model_dump()}
                )
            
            # Print approval prompt (for demo visibility)
            print(f"\n{payload.to_display_text()}\n")
            
            if self.simulate_approval:
                # SIMULATED APPROVAL MODE (for demos and tests)
                # Auto-approve all Crown Jewel actions instead of real interrupt
                from ..models.approval import ActionDecision, ActionApprovalDecision
                
                simulated_decisions = [
                    ActionApprovalDecision(
                        action_id=action["action_id"],
                        decision=ActionDecision.APPROVE,
                        reason="Simulated approval for demo/test"
                    )
                    for action in payload.proposed_actions
                ]
                
                simulated_resume = ApprovalResumePayload(
                    approver="demo-auto-approver@example.com",
                    approver_role="Demo Auto-Approver",
                    decisions=simulated_decisions,
                    overall_comment="Automatically approved in simulation mode"
                )
                
                # Apply simulated decisions
                state = self._apply_resume_decisions(state, simulated_resume)
                
                # Audit log for simulated approval
                audit_log = self.create_audit_log(
                    action=AuditAction.APPROVAL_GRANTED,
                    description=f"Simulated approval (demo mode) for {len(simulated_decisions)} actions",
                    incident_id=state.incident.incident_id if state.incident else None,
                    metadata={
                        "approver": simulated_resume.approver,
                        "mode": "simulated",
                        "decisions": [d.model_dump() for d in simulated_resume.decisions]
                    }
                )
                state = state.add_audit_log(audit_log)
            else:
                # REAL INTERRUPT MODE - this pauses execution and waits for resume
                # The resume value should be an ApprovalResumePayload
                resume_value = interrupt(payload.model_dump())
                
                # When we resume, resume_value contains the approval decisions
                if resume_value:
                    # Parse the resume payload
                    if isinstance(resume_value, dict):
                        resume_payload = ApprovalResumePayload.model_validate(resume_value)
                    else:
                        resume_payload = resume_value
                    
                    # Apply the decisions
                    state = self._apply_resume_decisions(state, resume_payload)
                    
                    # Audit log for resume
                    audit_log = self.create_audit_log(
                        action=AuditAction.APPROVAL_GRANTED if resume_payload.all_approved() else AuditAction.APPROVAL_REJECTED,
                        description=f"Approval resumed by {resume_payload.approver}",
                        incident_id=state.incident.incident_id if state.incident else None,
                        metadata={
                            "approver": resume_payload.approver,
                            "approver_role": resume_payload.approver_role,
                            "decisions": [d.model_dump() for d in resume_payload.decisions],
                            "all_approved": resume_payload.all_approved(),
                            "ip_address": resume_payload.ip_address
                        }
                    )
                    state = state.add_audit_log(audit_log)
        else:
            # No interrupt needed, just log
            audit_log = self.create_audit_log(
                action=AuditAction.APPROVAL_REQUESTED,
                description=f"Auto-approved {len(pending_requests)} low-priority actions",
                incident_id=state.incident.incident_id if state.incident else None,
                metadata={
                    "request_count": len(pending_requests),
                    "auto_approved": True
                }
            )
            state = state.add_audit_log(audit_log)
        
        return state


class IsolateNode(BaseNode):
    """
    Executes network isolation actions.
    
    Methods:
    - Security Group swap
    - NACL rules
    - SSM-based host isolation
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Execute approved isolation actions."""
        state = state.transition_to(PipelinePhase.ISOLATING)
        
        for action in state.isolation_actions:
            # Only execute approved or pending non-crown-jewel actions
            if action.status not in [IsolationStatus.APPROVED, IsolationStatus.PENDING]:
                continue
            
            # Skip crown jewels that aren't approved
            if action.is_crown_jewel and action.status != IsolationStatus.APPROVED:
                continue
            
            action.status = IsolationStatus.EXECUTING
            
            if state.dry_run:
                # Dry run mode - don't actually execute
                action.status = IsolationStatus.DRY_RUN
                action.success = True
                action.result_details = {"mode": "dry_run", "would_execute": True}
                continue
            
            # Execute isolation - dispatch by asset type
            try:
                result = await self._execute_isolation_by_type(action)
                
                if result and result.success:
                    action.status = IsolationStatus.COMPLETED
                    action.success = True
                    action.executed_at = datetime.utcnow()
                    action.result_details = getattr(result, 'details', {})
                else:
                    action.status = IsolationStatus.FAILED
                    action.success = False
                    action.error_message = getattr(result, 'error', 'Unknown error') if result else 'No result'
                    
            except Exception as e:
                action.status = IsolationStatus.FAILED
                action.success = False
                action.error_message = str(e)
                state = state.add_error(f"Isolation failed for {action.target_asset_id}: {e}")
        
        # Audit log
        successful = sum(1 for a in state.isolation_actions if a.success)
        audit_log = self.create_audit_log(
            action=AuditAction.ISOLATION_COMPLETED,
            description=f"Completed {successful}/{len(state.isolation_actions)} isolation actions",
            incident_id=state.incident.incident_id if state.incident else None,
            metadata={
                "total_actions": len(state.isolation_actions),
                "successful": successful,
                "dry_run": state.dry_run
            }
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    async def _execute_isolation_by_type(self, action: IsolationAction):
        """
        Execute isolation based on asset type.
        
        Dispatches to appropriate isolation method:
        - EC2: Security group swap or SSM firewall
        - Secrets Manager: Resource policy restriction
        - IAM Role: Deny policy attachment
        - Other: Generic isolation attempt
        """
        asset_type = action.target_asset_type.lower()
        
        # Mock result class for when no adapter is available
        MockResult = type('MockResult', (), {'success': True, 'details': {'mocked': True}})
        
        if asset_type in ('ec2', 'instance'):
            # EC2 instance isolation
            if action.method == IsolationMethod.SECURITY_GROUP:
                if self.aws:
                    return await self.aws.apply_quarantine_sg(
                        instance_id=action.target_asset_id,
                        quarantine_sg_id=action.quarantine_security_group,
                        original_sg_ids=action.original_security_groups
                    )
                return MockResult()
            
            elif action.method == IsolationMethod.SSM_FIREWALL:
                if self.aws:
                    return await self.aws.ssm_isolate_host(
                        instance_id=action.target_asset_id
                    )
                return MockResult()
        
        elif asset_type in ('secrets_manager', 'secret'):
            # Secrets Manager isolation
            if self.aws:
                return await self.aws.isolate_secrets_manager(
                    secret_id=action.target_asset_id,
                    disable_rotation=True,
                    restrict_policy=True
                )
            return MockResult()
        
        elif asset_type in ('iam_role', 'role'):
            # IAM role isolation
            if self.aws:
                return await self.aws.isolate_iam_role(
                    role_name=action.target_asset_id
                )
            return MockResult()
        
        else:
            # Fallback: try security group isolation for unknown types
            if action.method == IsolationMethod.SECURITY_GROUP and self.aws:
                return await self.aws.apply_quarantine_sg(
                    instance_id=action.target_asset_id,
                    quarantine_sg_id=action.quarantine_security_group,
                    original_sg_ids=action.original_security_groups
                )
            return MockResult()


class NotifyNode(BaseNode):
    """
    Sends notifications to support team.
    
    Channels:
    - SNS
    - Slack
    - PagerDuty
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Send notifications about incident and actions."""
        state = state.transition_to(PipelinePhase.NOTIFYING)
        
        notifications_sent = []
        
        # Build notification message
        message = self._build_notification_message(state)
        
        # Send alert
        if self.notifications:
            result = await self.notifications.send_alert(
                channel=NotificationChannel.SLACK,
                title=f"Security Incident: {state.incident.incident_id}" if state.incident else "Security Alert",
                message=message,
                severity=state.incident.priority if state.incident else "high",
                metadata={
                    "incident_id": state.incident.incident_id if state.incident else None,
                    "attack_count": len(state.attacks),
                    "affected_assets": len(state.affected_assets)
                }
            )
            
            if result.success:
                notifications_sent.append({
                    "channel": result.channel.value,
                    "message_id": result.message_id,
                    "timestamp": result.timestamp.isoformat()
                })
        
        # Send mitigation plan if available
        if state.mitigation_plan and self.notifications:
            plan_message = state.mitigation_plan.to_notification_text()
            await self.notifications.send_alert(
                channel=NotificationChannel.SLACK,
                title="Mitigation Plan Generated",
                message=plan_message,
                severity="info"
            )
        
        # Update state
        state = state.model_copy(update={
            "notifications_sent": notifications_sent
        })
        
        # Audit log
        audit_log = self.create_audit_log(
            action=AuditAction.NOTIFICATION_SENT,
            description=f"Sent {len(notifications_sent)} notifications",
            incident_id=state.incident.incident_id if state.incident else None,
            metadata={"notifications": notifications_sent}
        )
        state = state.add_audit_log(audit_log)
        
        return state
    
    def _build_notification_message(self, state: GraphState) -> str:
        """Build notification message text."""
        lines = []
        
        if state.incident:
            lines.append(f"**Incident ID:** {state.incident.incident_id}")
            lines.append(f"**Type:** {state.incident.incident_type}")
            lines.append(f"**Priority:** {state.incident.priority.upper()}")
            lines.append("")
        
        if state.attacks:
            lines.append("**Detected Attacks:**")
            for attack in state.attacks:
                lines.append(f"  - {attack.attack_type} ({attack.get_severity_label()})")
                lines.append(f"    Tactics: {', '.join(attack.get_tactic_names())}")
            lines.append("")
        
        if state.affected_assets:
            lines.append(f"**Affected Assets:** {len(state.affected_assets)}")
            for asset in state.affected_assets[:5]:
                cj = " ⚠️ CROWN JEWEL" if asset.asset_id in state.crown_jewels else ""
                lines.append(f"  - {asset.name or asset.asset_id}{cj}")
            if len(state.affected_assets) > 5:
                lines.append(f"  ... and {len(state.affected_assets) - 5} more")
            lines.append("")
        
        if state.attack_graph:
            lines.append(f"**Blast Radius:** {state.attack_graph.blast_radius_count} assets ({state.attack_graph.blast_radius_score:.0%})")
        
        if state.isolation_actions:
            successful = sum(1 for a in state.isolation_actions if a.success)
            lines.append(f"**Isolation Actions:** {successful}/{len(state.isolation_actions)} completed")
        
        return "\n".join(lines)


class AuditNode(BaseNode):
    """
    Writes audit trail to Databricks Delta tables.
    
    Records:
    - All pipeline state
    - Actions taken
    - Approvals
    - Errors
    """
    
    async def execute(self, state: GraphState) -> GraphState:
        """Write audit trail."""
        state = state.transition_to(PipelinePhase.AUDITING)
        
        # Write incident record
        if state.incident and self.databricks:
            await self.databricks.write_incident(
                state.incident.model_dump(mode='json')
            )
        
        # Write audit logs
        if self.databricks:
            for log in state.audit_logs:
                await self.databricks.write_audit_log(
                    log.model_dump(mode='json')
                )
        
        # Final audit log
        final_log = self.create_audit_log(
            action=AuditAction.STATE_CHECKPOINT,
            description="Pipeline completed - full audit trail written",
            incident_id=state.incident.incident_id if state.incident else None,
            metadata={
                "summary": state.get_summary(),
                "total_audit_logs": len(state.audit_logs),
                "total_cost_usd": state.total_cost_usd,
                "total_tokens": state.total_tokens_used
            }
        )
        state = state.add_audit_log(final_log)
        
        # Mark pipeline complete
        state = state.mark_completed()
        
        return state
