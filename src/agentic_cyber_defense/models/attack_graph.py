"""
Attack Graph data models for lateral movement and blast radius analysis.
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any, Set
from pydantic import BaseModel, Field


class NodeType(str, Enum):
    """Types of nodes in the attack graph."""
    ASSET = "asset"
    VULNERABILITY = "vulnerability"
    ATTACKER = "attacker"
    ENTRY_POINT = "entry_point"
    TARGET = "target"
    CROWN_JEWEL = "crown_jewel"
    COMPROMISED = "compromised"


class EdgeType(str, Enum):
    """Types of edges representing relationships/attack paths."""
    NETWORK_ACCESS = "network_access"       # Can reach via network
    LATERAL_MOVEMENT = "lateral_movement"   # Can move laterally
    PRIVILEGE_ESCALATION = "privilege_escalation"  # Can escalate privileges
    EXPLOITS = "exploits"                   # Vulnerability exploits asset
    CREDENTIAL_ACCESS = "credential_access"  # Has credential access to
    DATA_FLOW = "data_flow"                 # Data flows to
    TRUST = "trust"                         # Trust relationship
    COMPROMISED = "compromised"             # Attack path realized


class AttackGraphNode(BaseModel):
    """
    Represents a node in the attack graph.
    
    Nodes can be assets, vulnerabilities, or abstract concepts
    like entry points and targets.
    """
    
    # Core identification
    node_id: str = Field(..., description="Unique node identifier")
    node_type: NodeType = Field(..., description="Type of node")
    
    # Reference to actual entity
    entity_id: Optional[str] = Field(None, description="ID of referenced asset/vuln")
    entity_type: Optional[str] = Field(None, description="Type of referenced entity")
    
    # Display
    label: str = Field(default="", description="Display label for the node")
    
    # State
    is_compromised: bool = Field(default=False, description="Whether node is compromised")
    compromise_confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Confidence of compromise")
    compromise_timestamp: Optional[datetime] = Field(None, description="When compromised")
    
    # Risk metrics
    criticality: float = Field(default=0.5, ge=0.0, le=1.0, description="Node criticality")
    reachability: float = Field(default=0.0, ge=0.0, le=1.0, description="Reachability from attacker")
    is_crown_jewel: bool = Field(default=False, description="Whether node is a Crown Jewel asset")
    
    # Metadata
    properties: Dict[str, Any] = Field(default_factory=dict, description="Additional properties")
    tags: List[str] = Field(default_factory=list, description="Classification tags")


class AttackGraphEdge(BaseModel):
    """
    Represents an edge (relationship/attack path) in the attack graph.
    """
    
    # Core identification
    edge_id: str = Field(..., description="Unique edge identifier")
    edge_type: EdgeType = Field(..., description="Type of relationship")
    
    # Endpoints
    source_id: str = Field(..., description="Source node ID")
    target_id: str = Field(..., description="Target node ID")
    
    # Edge properties
    weight: float = Field(default=1.0, ge=0.0, description="Edge weight/cost")
    probability: float = Field(default=0.5, ge=0.0, le=1.0, description="Probability of traversal")
    
    # Attack context
    technique_id: Optional[str] = Field(None, description="MITRE technique used")
    vulnerability_id: Optional[str] = Field(None, description="CVE exploited")
    
    # State
    is_active: bool = Field(default=False, description="Whether path was actually used")
    
    # Metadata
    description: str = Field(default="", description="Edge description")
    properties: Dict[str, Any] = Field(default_factory=dict, description="Additional properties")


class AttackGraph(BaseModel):
    """
    Represents the full attack graph showing vulnerable/affected devices,
    network reachability, lateral movement paths, and blast radius.
    """
    
    # Core identification
    graph_id: str = Field(..., description="Unique graph identifier")
    incident_id: Optional[str] = Field(None, description="Related incident ID")
    
    # Graph structure
    nodes: List[AttackGraphNode] = Field(default_factory=list, description="Graph nodes")
    edges: List[AttackGraphEdge] = Field(default_factory=list, description="Graph edges")
    
    # Attack context
    entry_points: List[str] = Field(default_factory=list, description="Entry point node IDs")
    compromised_nodes: List[str] = Field(default_factory=list, description="Compromised node IDs")
    target_nodes: List[str] = Field(default_factory=list, description="Target node IDs")
    crown_jewel_nodes: List[str] = Field(default_factory=list, description="Crown Jewel node IDs")
    
    # Blast radius analysis
    blast_radius_count: int = Field(default=0, ge=0, description="Number of assets in blast radius")
    blast_radius_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Blast radius severity (0-1)")
    
    # Risk metrics
    max_path_length: int = Field(default=0, ge=0, description="Maximum attack path length")
    critical_paths: List[List[str]] = Field(default_factory=list, description="Critical attack paths")
    
    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When graph was built")
    updated_at: datetime = Field(default_factory=datetime.utcnow, description="Last update time")
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    
    def get_node(self, node_id: str) -> Optional[AttackGraphNode]:
        """Get a node by ID."""
        for node in self.nodes:
            if node.node_id == node_id:
                return node
        return None
    
    def get_outgoing_edges(self, node_id: str) -> List[AttackGraphEdge]:
        """Get all outgoing edges from a node."""
        return [e for e in self.edges if e.source_id == node_id]
    
    def get_incoming_edges(self, node_id: str) -> List[AttackGraphEdge]:
        """Get all incoming edges to a node."""
        return [e for e in self.edges if e.target_id == node_id]
    
    def get_neighbors(self, node_id: str) -> Set[str]:
        """Get IDs of all neighboring nodes."""
        neighbors = set()
        for edge in self.edges:
            if edge.source_id == node_id:
                neighbors.add(edge.target_id)
            elif edge.target_id == node_id:
                neighbors.add(edge.source_id)
        return neighbors
    
    def calculate_blast_radius(self) -> Set[str]:
        """
        Calculate blast radius from compromised nodes.
        
        Uses BFS to find all reachable nodes from compromised nodes,
        weighted by edge probabilities.
        
        Returns:
            Set of node IDs in the blast radius
        """
        if not self.compromised_nodes:
            return set()
        
        # BFS from all compromised nodes
        visited = set(self.compromised_nodes)
        queue = list(self.compromised_nodes)
        
        while queue:
            current = queue.pop(0)
            for edge in self.get_outgoing_edges(current):
                # Only follow edges with significant probability
                if edge.probability >= 0.3 and edge.target_id not in visited:
                    visited.add(edge.target_id)
                    queue.append(edge.target_id)
        
        return visited
    
    def get_path_to_crown_jewels(self) -> List[List[str]]:
        """
        Find all paths from entry points to crown jewels.
        
        Returns:
            List of paths (each path is a list of node IDs)
        """
        if not self.entry_points or not self.crown_jewel_nodes:
            return []
        
        paths = []
        
        for entry in self.entry_points:
            for target in self.crown_jewel_nodes:
                path = self._find_path(entry, target)
                if path:
                    paths.append(path)
        
        return paths
    
    def _find_path(self, start: str, end: str, max_depth: int = 10) -> Optional[List[str]]:
        """
        Find shortest path between two nodes using BFS.
        """
        if start == end:
            return [start]
        
        visited = {start}
        queue = [(start, [start])]
        
        while queue and len(queue[0][1]) < max_depth:
            current, path = queue.pop(0)
            
            for edge in self.get_outgoing_edges(current):
                next_node = edge.target_id
                if next_node not in visited:
                    new_path = path + [next_node]
                    if next_node == end:
                        return new_path
                    visited.add(next_node)
                    queue.append((next_node, new_path))
        
        return None
    
    def get_isolation_priority_order(self) -> List[str]:
        """
        Get nodes ordered by isolation priority.
        
        Prioritizes:
        1. Entry points that are compromised
        2. Nodes with paths to crown jewels
        3. Nodes by blast radius impact
        """
        priority_scores: Dict[str, float] = {}
        
        for node in self.nodes:
            score = 0.0
            
            # Compromised nodes get high priority
            if node.is_compromised:
                score += 10.0
            
            # Entry points are critical
            if node.node_id in self.entry_points:
                score += 5.0
            
            # Nodes with paths to crown jewels
            has_path_to_cj = any(
                node.node_id in path 
                for path in self.critical_paths
            )
            if has_path_to_cj:
                score += 3.0
            
            # Factor in criticality
            score += node.criticality * 2.0
            
            priority_scores[node.node_id] = score
        
        # Sort by score descending
        sorted_nodes = sorted(
            priority_scores.keys(),
            key=lambda x: priority_scores[x],
            reverse=True
        )
        
        return sorted_nodes
    
    def to_mermaid(self) -> str:
        """
        Generate Mermaid diagram representation of the attack graph.
        """
        lines = ["graph TD"]
        
        # Add nodes with styling
        for node in self.nodes:
            style = ""
            if node.is_compromised:
                style = ":::compromised"
            elif node.node_type == NodeType.CROWN_JEWEL:
                style = ":::crownjewel"
            elif node.node_type == NodeType.ENTRY_POINT:
                style = ":::entrypoint"
            
            label = node.label or node.node_id
            lines.append(f"    {node.node_id}[{label}]{style}")
        
        # Add edges
        for edge in self.edges:
            arrow = "-->"
            if edge.is_active:
                arrow = "==>"
            label = edge.edge_type.value
            lines.append(f"    {edge.source_id} {arrow}|{label}| {edge.target_id}")
        
        # Add style definitions
        lines.append("    classDef compromised fill:#ff6b6b,stroke:#c92a2a")
        lines.append("    classDef crownjewel fill:#ffd43b,stroke:#fab005")
        lines.append("    classDef entrypoint fill:#69db7c,stroke:#2f9e44")
        
        return "\n".join(lines)

    class Config:
        """Pydantic model configuration."""
        json_schema_extra = {
            "example": {
                "graph_id": "ag-2024-001",
                "incident_id": "INC-2024-0001",
                "nodes": [
                    {"node_id": "attacker", "node_type": "attacker", "label": "External Attacker"},
                    {"node_id": "web-server", "node_type": "asset", "label": "Web Server", "is_compromised": True},
                    {"node_id": "db-server", "node_type": "crown_jewel", "label": "Production DB"}
                ],
                "edges": [
                    {"edge_id": "e1", "edge_type": "network_access", "source_id": "attacker", "target_id": "web-server"},
                    {"edge_id": "e2", "edge_type": "lateral_movement", "source_id": "web-server", "target_id": "db-server"}
                ],
                "blast_radius_count": 5,
                "blast_radius_score": 0.7
            }
        }
