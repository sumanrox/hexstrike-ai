from enum import Enum
from typing import Dict, List
import heapq
import json
import os
import logging

logger = logging.getLogger(__name__)

class NodeType(Enum):
    USER = "user"
    COMPUTER = "computer"
    DOMAIN = "domain"
    GPO = "gpo"
    CERT_TEMPLATE = "cert_template"

class EdgeType(Enum):
    ADMIN_TO = "admin_to"
    MEMBER_OF = "member_of"
    CAN_RELAY = "can_relay"
    ESC1 = "esc1"
    GPP_PASS = "gpp_pass"
    SQL_LINK = "sql_link"
    CONSTRAINED_DELEGATION = "constrained_delegation"

TECHNIQUE_WEIGHTS = {
    EdgeType.MEMBER_OF: 0.1,
    EdgeType.ADMIN_TO: 0.5,
    EdgeType.CAN_RELAY: 0.8,
    EdgeType.ESC1: 0.4,
    EdgeType.GPP_PASS: 0.2,
    EdgeType.SQL_LINK: 0.6,
    EdgeType.CONSTRAINED_DELEGATION: 0.5
}

class ADKnowledgeGraph:
    def __init__(self, storage_path: str = "hexstrike_graph.json"):
        self.nodes = {}
        self.edges = []
        self.storage_path = storage_path
        self.load()

    def add_node(self, node_id: str, node_type: NodeType, properties: Dict = None):
        self.nodes[node_id] = {"type": node_type.value if isinstance(node_type, NodeType) else node_type, "properties": properties or {}}
        self.save()

    def add_edge(self, source: str, target: str, edge_type: EdgeType, properties: Dict = None):
        weight = TECHNIQUE_WEIGHTS.get(edge_type, 1.0)
        self.edges.append({
            "source": source,
            "target": target,
            "type": edge_type.value if isinstance(edge_type, EdgeType) else edge_type,
            "weight": weight,
            "properties": properties or {}
        })
        self.save()

    def find_path(self, start_node: str, target_type: NodeType) -> List[Dict]:
        target_val = target_type.value if isinstance(target_type, NodeType) else target_type
        distances = {node: float('inf') for node in self.nodes}
        distances[start_node] = 0
        pq = [(0, start_node, [])]
        
        while pq:
            current_distance, current_node, path = heapq.heappop(pq)
            if current_distance > distances[current_node]:
                continue
            if current_node != start_node and self.nodes[current_node]["type"] == target_val:
                return path
            for edge in self.edges:
                if edge["source"] == current_node:
                    distance = current_distance + edge["weight"]
                    if distance < distances[edge["target"]]:
                        distances[edge["target"]] = distance
                        heapq.heappush(pq, (distance, edge["target"], path + [edge]))
        return []

    def save(self):
        try:
            data = {"nodes": self.nodes, "edges": self.edges}
            with open(self.storage_path, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save graph: {e}")

    def load(self):
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r") as f:
                    data = json.load(f)
                    self.nodes = data.get("nodes", {})
                    self.edges = data.get("edges", [])
            except Exception as e:
                logger.error(f"Failed to load graph: {e}")
