"""Derive asset identity and provenance from read-only assessment evidence."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from autorecon.dashboard_api.database import DashboardConnection
from autorecon.dashboard_api.errors import not_found
from autorecon.dashboard_api.intelligence import (
    EvidenceQuery,
    EvidenceRow,
    TimelineEvent,
    _timeline,
    approved_domains,
    evidence_window,
)
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import AssessmentSummary

AssetType = Literal["domain", "hostname", "ip", "url", "port", "directory"]
RelationshipType = Literal["domain_hostname", "host_url", "host_port", "url_http", "url_directory"]
EVIDENCE_LIMIT = 1000
DETAIL_LIMIT = 30
EDGE_LIMIT = 100


class AssetQuery(EvidenceQuery):
    q: Annotated[str, Field(min_length=1, max_length=4096)] | None = None
    asset_type: AssetType | None = None
    relationship: RelationshipType | None = None
    exact: bool = False
    web_assets: bool = False
    window: Annotated[int, Field(ge=1, le=10000)] = 1
    related_to: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None


class Asset(BaseModel):
    id: str
    type: AssetType
    value: str
    first_recorded_at: str | None
    latest_recorded_at: str | None
    observation_count: int
    sources: list[str]
    validation: Literal["approved_scope", "accepted"]


class Relationship(BaseModel):
    source_id: str
    destination_id: str
    type: RelationshipType
    assessment_id: UUID
    verification: Literal["approved_scope", "imported_evidence"]
    scope_revision: int
    evidence: EvidenceRow
    support_count: int
    sources: list[str]


class AssetScope(BaseModel):
    assessment_id: UUID
    revision: int
    evidence_reviewed: int
    evidence_total: int
    evidence_window: int
    evidence_window_size: int
    truncated: bool


class AssetHistoryQuery(AssetQuery):
    comparison: UUID


class AssetPage(AssetScope):
    items: list[Asset]
    relationships: list[Relationship]
    relationships_limited: bool
    page: int
    page_size: int
    total: int


class AssetInsight(BaseModel):
    code: str
    count: int
    evidence_id: str | None = None


class AssetDetail(AssetScope):
    asset: Asset
    related: list[Asset]
    relationships: list[Relationship]
    relationships_total: int
    evidence: list[EvidenceRow]
    audit: list[TimelineEvent]
    insights: list[AssetInsight]


class AssetHistory(AssetScope):
    comparison: AssetScope
    presence: Literal["both", "selected_only", "comparison_only"]
    comparison_asset: Asset | None
    observations_changed: bool | None
    selected_only_relationships: int
    comparison_only_relationships: int
    selected_examples: list["HistoryRelationship"]
    comparison_examples: list["HistoryRelationship"]


class HistoryRelationship(BaseModel):
    source: str
    destination: str
    relationship: Relationship


@dataclass
class Node:
    type: AssetType
    value: str
    records: dict[str, EvidenceRow] = field(default_factory=dict)

    def project(self, identifier: str) -> Asset:
        times = sorted(row.timestamp for row in self.records.values() if row.timestamp)
        return Asset(
            id=identifier,
            type=self.type,
            value=self.value,
            first_recorded_at=times[0] if times else None,
            latest_recorded_at=times[-1] if times else None,
            observation_count=len(self.records),
            sources=_sources(self.records),
            validation="approved_scope" if self.type == "domain" else "accepted",
        )


def _sources(records: dict[str, EvidenceRow]) -> list[str]:
    return sorted({row.source for row in records.values() if row.source})[:DETAIL_LIMIT]


Edge = tuple[str, str, RelationshipType]


def asset_id(kind: AssetType, value: str) -> str:
    return sha256(f"{kind}\0{value}".encode()).hexdigest()


@dataclass
class Inventory:
    scope: AssetScope
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[Edge, dict[str, EvidenceRow]] = field(default_factory=lambda: defaultdict(dict))
    evidence: list[EvidenceRow] = field(default_factory=list)

    def add(self, kind: AssetType, value: str, row: EvidenceRow | None = None) -> str:
        identifier = asset_id(kind, value)
        node = self.nodes.setdefault(identifier, Node(kind, value))
        if row is not None:
            node.records[row.id] = row
        return identifier

    def link(self, source: str, destination: str, kind: RelationshipType, row: EvidenceRow) -> None:
        self.edges[source, destination, kind][row.id] = row

    def relationship(self, edge: Edge) -> Relationship:
        source, destination, kind = edge
        records = self.edges[edge]
        return Relationship(
            source_id=source,
            destination_id=destination,
            type=kind,
            assessment_id=self.scope.assessment_id,
            scope_revision=self.scope.revision,
            verification="approved_scope" if kind == "domain_hostname" else "imported_evidence",
            evidence=next(iter(records.values())),
            support_count=len(records),
            sources=_sources(records),
        )


def _host_type(host: str) -> AssetType:
    try:
        ip_address(host)
    except ValueError:
        return "hostname"
    return "ip"


def _inventory(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    query: AssetQuery,
    *,
    utc_dates: bool = False,
) -> Inventory:
    rows, total = evidence_window(
        conn,
        assessment,
        EvidenceQuery.model_validate(
            query.model_dump(
                exclude={
                    "q",
                    "page",
                    "page_size",
                    "asset_type",
                    "exact",
                    "relationship",
                    "related_to",
                    "web_assets",
                    "window",
                    "comparison",
                },
                mode="json",
            )
        ),
        EVIDENCE_LIMIT,
        offset=(query.window - 1) * EVIDENCE_LIMIT,
        utc_dates=utc_dates,
    )
    domains, domain_limit = approved_domains(conn, assessment)
    inventory = Inventory(
        AssetScope(
            assessment_id=assessment.assessment_id,
            revision=assessment.revision,
            evidence_reviewed=len(rows),
            evidence_total=total,
            evidence_window=query.window,
            evidence_window_size=EVIDENCE_LIMIT,
            truncated=len(rows) < total or domain_limit,
        ),
        evidence=rows,
    )
    if query.validation == "rejected":
        return inventory
    # Scope-only domains have evidence-independent approval, and no associated date/source.
    if query.source is None and query.start is None and query.end is None and query.batch is None:
        for domain in domains:
            inventory.add("domain", domain.name)
    rules = {domain.name: domain.include_subdomains for domain in domains}
    for row in rows:
        if not row.hostname:
            continue
        kind = _host_type(row.hostname)
        host = inventory.add(kind, row.hostname, row)
        if kind == "hostname":
            suffix = row.hostname
            while suffix:
                if suffix in rules and (suffix == row.hostname or rules[suffix]):
                    scope = inventory.add("domain", suffix, row)
                    inventory.link(scope, host, "domain_hostname", row)
                suffix = suffix.partition(".")[2]
        if row.kind == "port" and row.port is not None:
            port = inventory.add("port", f"{row.hostname} / {row.port} TCP", row)
            inventory.link(host, port, "host_port", row)
        if not row.origin:
            continue
        url = inventory.add("url", row.origin, row)
        inventory.link(host, url, "host_url", row)
        if row.kind == "http":
            inventory.link(url, row.id, "url_http", row)
        if row.kind == "directory" and row.normalized and row.normalized.startswith("/"):
            directory = inventory.add("directory", row.origin + row.normalized, row)
            inventory.link(url, directory, "url_directory", row)
    return inventory


def _read_inventory(conn: DashboardConnection, assessment_id: UUID, query: AssetQuery) -> Inventory:
    return _inventory(conn, DashboardRepository(conn).assessment(assessment_id), query)


def assets(conn: DashboardConnection, assessment_id: UUID, query: AssetQuery) -> AssetPage:
    inventory = _read_inventory(conn, assessment_id, query)
    edges = [
        edge for edge in inventory.edges if not query.relationship or edge[2] == query.relationship
    ]
    connected = set()
    if query.related_to:
        connected.add(query.related_to)
        connected.update(
            node for edge in edges if query.related_to in edge[:2] for node in edge[:2]
        )
    elif query.relationship:
        connected.update(node for edge in edges for node in edge[:2])
    needle = query.q.casefold() if query.q else None
    matches = []
    for identifier, node in inventory.nodes.items():
        if query.validation == "accepted" and node.type == "domain":
            continue
        if query.web_assets and node.type not in {"url", "directory"}:
            continue
        if (query.asset_type and node.type != query.asset_type) or (
            connected and identifier not in connected
        ):
            continue
        if query.relationship and not connected:
            continue
        if needle is not None:
            value = node.value.casefold()
            if (query.exact and query.q != node.value) or (not query.exact and needle not in value):
                continue
        matches.append((node.type, node.value, identifier))
    matches.sort(key=lambda item: (item[2] != query.related_to, item))
    start = (query.page - 1) * query.page_size
    selected = [identifier for _, _, identifier in matches[start : start + query.page_size]]
    visible = set(selected)
    in_page = [
        edge
        for edge in edges
        if edge[0] in visible and (edge[1] in visible or edge[2] == "url_http")
    ]
    return AssetPage(
        **inventory.scope.model_dump(),
        items=[inventory.nodes[key].project(key) for key in selected],
        relationships=[inventory.relationship(edge) for edge in in_page[:EDGE_LIMIT]],
        relationships_limited=len(in_page) > EDGE_LIMIT,
        page=query.page,
        page_size=query.page_size,
        total=len(matches),
    )


def asset_detail(
    conn: DashboardConnection, assessment_id: UUID, asset_id: str, query: AssetQuery
) -> AssetDetail:
    assessment = DashboardRepository(conn).assessment(assessment_id)
    inventory = _inventory(conn, assessment, query)
    node = inventory.nodes.get(asset_id)
    if node is None:
        raise not_found("asset")
    asset = node.project(asset_id)
    edges = [edge for edge in inventory.edges if asset_id in edge[:2]]
    related = dict.fromkeys(
        key for edge in edges for key in edge[:2] if key != asset_id and key in inventory.nodes
    )
    events, _ = _timeline(conn, assessment)
    batches = {row.batch_id for row in node.records.values() if row.batch_id}
    evidence = list(node.records.values())
    insights = _insights(asset, evidence, [inventory.edges[edge] for edge in edges])
    picked = dict.fromkeys(insight.evidence_id for insight in insights if insight.evidence_id)
    picked.update(dict.fromkeys(row.id for row in evidence))
    return AssetDetail(
        **inventory.scope.model_dump(),
        asset=asset,
        related=[inventory.nodes[key].project(key) for key in list(related)[:DETAIL_LIMIT]],
        relationships=[inventory.relationship(edge) for edge in edges[:DETAIL_LIMIT]],
        relationships_total=len(edges),
        evidence=[node.records[key] for key in list(picked)[:DETAIL_LIMIT]],
        audit=[event for event in events if event.batch_id in batches][:DETAIL_LIMIT],
        insights=insights,
    )


def _insights(
    asset: Asset, evidence: list[EvidenceRow], links: list[dict[str, EvidenceRow]]
) -> list[AssetInsight]:
    output = []
    if not evidence:
        output.append(AssetInsight(code="no_observations", count=0))
    if asset.type == "hostname" and not any(row.kind == "http" for row in evidence):
        output.append(AssetInsight(code="no_imported_http", count=0, evidence_id=evidence[0].id))
    unknown = [row for row in evidence if row.kind == "port" and row.state == "unknown"]
    if unknown:
        output.append(
            AssetInsight(code="unknown_port_states", count=len(unknown), evidence_id=unknown[0].id)
        )
    values = {
        row.state
        for row in evidence
        if row.kind == "port" and row.state not in (None, "unknown", "other")
    }
    if asset.type == "port" and len(values) > 1:
        output.append(
            AssetInsight(
                code="different_reported_port_states", count=len(values), evidence_id=evidence[0].id
            )
        )
    single_source = [next(iter(link)) for link in links if len(_sources(link)) == 1]
    if single_source:
        output.append(
            AssetInsight(
                code="single_source_relationships",
                count=len(single_source),
                evidence_id=single_source[0],
            )
        )
    cutoff = (datetime.now(UTC) - timedelta(days=90)).date().isoformat()
    if asset.latest_recorded_at and asset.latest_recorded_at[:10] < cutoff:
        output.append(
            AssetInsight(
                code="latest_evidence_over_90_days", count=len(evidence), evidence_id=evidence[0].id
            )
        )
    return output


def asset_history(
    conn: DashboardConnection, assessment_id: UUID, asset_id: str, query: AssetHistoryQuery
) -> AssetHistory:
    left = _read_inventory(conn, assessment_id, query)
    comparison_query = query.model_copy(update={"batch": None, "record": None})
    right = _read_inventory(conn, query.comparison, comparison_query)
    one, two = left.nodes.get(asset_id), right.nodes.get(asset_id)
    if one is None and two is None:
        raise not_found("asset")

    def links(inventory: Inventory) -> set[Edge]:
        return {edge for edge in inventory.edges if asset_id in edge[:2] and edge[2] != "url_http"}

    def observations(node: Node) -> set[tuple]:
        return {
            (row.kind, row.hostname, row.origin, row.normalized, row.port, row.status, row.state)
            for row in node.records.values()
        }

    def examples(inventory: Inventory, differences: set[Edge]) -> list[HistoryRelationship]:
        return [
            HistoryRelationship(
                source=inventory.nodes[edge[0]].value,
                destination=inventory.nodes[edge[1]].value,
                relationship=inventory.relationship(edge),
            )
            for edge in sorted(differences)[:DETAIL_LIMIT]
        ]

    selected_only = links(left) - links(right)
    comparison_only = links(right) - links(left)

    return AssetHistory(
        **left.scope.model_dump(),
        comparison=right.scope,
        presence="both" if one and two else "selected_only" if one else "comparison_only",
        comparison_asset=two.project(asset_id) if two else None,
        observations_changed=observations(one) != observations(two) if one and two else None,
        selected_only_relationships=len(selected_only),
        comparison_only_relationships=len(comparison_only),
        selected_examples=examples(left, selected_only),
        comparison_examples=examples(right, comparison_only),
    )
