"""Build advanced reports from the safe dashboard projection in one read snapshot."""

from datetime import UTC, date, datetime
from hashlib import sha256
from itertools import islice
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from autorecon.core.scope import ScopeRules
from autorecon.dashboard_api.analytics import AnalyticsQuery, Finding, _batches, analytics_report
from autorecon.dashboard_api.assets import AssetQuery, Inventory, _host_type, _inventory, asset_id
from autorecon.dashboard_api.database import DashboardConnection
from autorecon.dashboard_api.errors import DashboardError
from autorecon.dashboard_api.historical_comparison import ComparisonQuery, historical_comparison
from autorecon.dashboard_api.intelligence import (
    EvidenceQuery,
    EvidenceRow,
    _lifecycle,
    _safe_timestamp,
    _safe_uuid,
    _timeline,
    evidence_window,
)
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import AssessmentSummary
from autorecon.reporting.render import REPORT_TITLES
from autorecon.reporting.snapshot import REPORT_VERSION

ReportType = Literal["executive", "technical", "inventory", "comparison", "quality"]
REPORT_SECTIONS = (
    "overview",
    "scope",
    "evidence",
    "assets",
    "relationships",
    "provenance",
    "audit",
    "analytics",
    "trends",
    "quality",
    "insights",
    "comparison",
)
REPORT_DEFAULT_SECTIONS = {
    "executive": ("overview", "scope", "analytics", "quality", "insights"),
    "technical": REPORT_SECTIONS[:-1],
    "inventory": ("overview", "evidence", "provenance"),
    "comparison": ("overview", "scope", "comparison", "quality"),
    "quality": ("overview", "provenance", "quality", "insights"),
}
_REQUIRED_SECTION = {"inventory": "evidence", "comparison": "comparison", "quality": "quality"}
_CATEGORIES = {"hostname": "hostnames", "http": "http", "port": "ports", "directory": "directories"}
_EXAMPLES = 50
_BATCHES = 25
_TREND_ROWS = 90
_SUPPORT_REFS = 8


class ReportQuery(AnalyticsQuery):
    report_type: ReportType = "technical"
    sections: Annotated[str, Field(min_length=1, max_length=180)] | None = None
    charts: bool = True
    evidence_details: bool = True
    comparison: UUID | None = None

    def selected_sections(self) -> tuple[str, ...]:
        if self.sections is not None:
            selected = set(self.sections.split(","))
        else:
            selected = set(REPORT_DEFAULT_SECTIONS[self.report_type])
            if self.comparison is not None:
                selected.add("comparison")
        return tuple(section for section in REPORT_SECTIONS if section in selected)

    @model_validator(mode="after")
    def check_report(self) -> Self:
        if self.sections is not None:
            requested = self.sections.split(",")
            if len(set(requested)) != len(requested) or not set(requested).issubset(
                REPORT_SECTIONS
            ):
                raise ValueError("Unknown or repeated report section.")
        selected = self.selected_sections()
        required = _REQUIRED_SECTION.get(self.report_type)
        if required is not None and required not in selected:
            raise ValueError("The selected report type requires its primary section.")
        if "comparison" in selected and self.comparison is None:
            raise ValueError("Choose a second assessment for comparison.")
        if self.comparison is not None and "comparison" not in selected:
            raise ValueError("Include the comparison section when selecting a second assessment.")
        return self


def _scope(conn: DashboardConnection, assessment: AssessmentSummary) -> tuple[dict, bool]:
    row = conn.execute(
        """SELECT acknowledged, CASE WHEN length(rules) <= 65536 THEN rules END FROM scope_revisions
           WHERE scope_id=? AND revision=?""",
        (str(assessment.scope_id), assessment.revision),
    ).fetchone()
    if row[1] is None:
        return {"acknowledged": bool(row[0]), "rules_available": False}, True
    rules = ScopeRules.model_validate_json(row[1]).model_dump(mode="json")
    return (
        {
            "acknowledged": bool(row[0]),
            **{name: values[:_EXAMPLES] for name, values in rules.items()},
        },
        any(len(values) > _EXAMPLES for values in rules.values()),
    )


def _evidence_record(row: EvidenceRow, details: bool) -> dict:
    source = row.source
    batch = str(row.batch_id) if row.batch_id is not None else None
    record = {
        "id": row.id,
        "category": row.kind,
        "asset_id": asset_id(_host_type(row.hostname), row.hostname) if row.hostname else None,
        "asset": row.hostname or None,
        "source": source,
        "import_batch_id": batch,
        "observed_at": row.timestamp,
        "validation_status": row.validation_status,
        "provenance": {"evidence_id": row.id, "source": source, "batch_id": batch},
    }
    if details:
        record.update(
            original=row.original,
            normalized=row.normalized,
            origin=row.origin,
            port=row.port,
            reported_status=row.status,
            reported_state=row.state,
        )
    return record


def _batches_section(
    conn: DashboardConnection, assessment: AssessmentSummary, query: ReportQuery
) -> list[dict]:
    if "import_batches" not in conn.optional_tables:
        return []
    selected, bindings = _batches(conn, assessment, query.start, query.end)
    rows = conn.execute(
        f"""SELECT b.batch_id, b.evidence_kind, b.imported_at, s.incomplete
            FROM ({selected}) s JOIN import_batches b ON b.batch_id=s.batch_id
            ORDER BY b.imported_at DESC, b.batch_id LIMIT ?""",
        [*bindings, _BATCHES],
    )
    return [
        {
            "batch_id": str(identifier),
            "evidence_kind": kind,
            "imported_at": _safe_timestamp(stamp),
            "summary_available": not bool(incomplete),
        }
        for value, kind, stamp, incomplete in rows
        if (identifier := _safe_uuid(value)) is not None and kind in _CATEGORIES
    ]


def _finding(finding: Finding) -> dict:
    record = finding.model_dump(mode="json", exclude={"generated_at"})
    record["explanation"] = (
        "Computed from retained assessment records for the reporting period."
        if finding.count_basis == "exact"
        else "Computed from the bounded observation review window."
    )
    supporting_hosts = {ref.hostname for ref in finding.evidence if ref.hostname}
    if len(supporting_hosts) == 1:
        host = next(iter(supporting_hosts))
        record.update(asset=host, asset_id=asset_id(_host_type(host), host))
    else:
        record.update(asset=None, asset_id=None)
    return record


def _asset_insight(
    inventory: Inventory,
    identifier: str,
    rule: str,
    description: str,
    action: str,
    records: dict[str, EvidenceRow],
) -> dict:
    samples = list(islice(records.values(), _SUPPORT_REFS))
    assessment_id = str(inventory.scope.assessment_id)
    return {
        "id": sha256(f"{assessment_id}:{rule}:{identifier}".encode()).hexdigest(),
        "rule": rule,
        "asset_id": identifier,
        "asset": inventory.nodes[identifier].value,
        "assessment_id": assessment_id,
        "priority": "information",
        "description": description,
        "explanation": "Based on retained observations in the report's declared review window.",
        "records": [row.id for row in samples],
        "sources": sorted({row.source for row in samples if row.source}),
        "evidence": [_evidence_record(row, False)["provenance"] for row in samples],
        "action": action,
    }


def _inventory_insights(inventory: Inventory) -> list[dict]:
    results = []
    if not inventory.scope.truncated:
        for identifier, node in inventory.nodes.items():
            if node.type != "hostname":
                continue
            kinds = {row.kind for row in node.records.values()}
            if "http" in kinds and "port" not in kinds:
                results.append(
                    _asset_insight(
                        inventory,
                        identifier,
                        "http_without_port_evidence",
                        "This hostname has retained HTTP observations and no port observations.",
                        "Check whether port evidence is expected for this hostname.",
                        {key: row for key, row in node.records.items() if row.kind == "http"},
                    )
                )
                if len(results) >= _SUPPORT_REFS:
                    break
    for (source, target, kind), records in inventory.edges.items():
        if len({row.source for row in records.values() if row.source}) != 1:
            continue
        result = _asset_insight(
            inventory,
            source,
            "single_source_relationship",
            "One recorded source label supports this relationship in the review window.",
            "Review the supporting record and confirm whether corroborating evidence is available.",
            records,
        )
        edge_key = f"{result['id']}:{kind}:{target}"
        result.update(id=sha256(edge_key.encode()).hexdigest(), relationship=kind, target_id=target)
        results.append(result)
        if len(results) >= _SUPPORT_REFS:
            break
    return results[:_SUPPORT_REFS]


def _relationships(inventory: Inventory) -> list[dict]:
    items = []
    for source, target, kind in islice(inventory.edges, _EXAMPLES):
        edge = inventory.relationship((source, target, kind))
        items.append(
            {
                "source_asset_id": source,
                "source_asset": inventory.nodes[source].value,
                "destination_id": target,
                "destination": inventory.nodes[target].value
                if target in inventory.nodes
                else target,
                "relationship": kind,
                "verification": edge.verification,
                "support_count": edge.support_count,
                "sources": edge.sources,
                "evidence_id": edge.evidence.id,
                "import_batch_id": str(edge.evidence.batch_id) if edge.evidence.batch_id else None,
            }
        )
    return items


def _comparison(
    conn: DashboardConnection, assessment_id: UUID, query: ReportQuery, limits: list[str]
) -> list[dict]:
    rows = []
    for category in ("observations", "relationships"):
        report = historical_comparison(
            conn,
            assessment_id,
            ComparisonQuery(
                comparison=query.comparison,
                category=category,
                start=_iso(query.start),
                end=_iso(query.end),
                page_size=_BATCHES,
            ),
        )
        data = report.model_dump(mode="json", exclude={"items"})
        rows.append({"category": category, "status": "summary", "details": data})
        for row in report.items:
            rows.append(
                {
                    "category": category,
                    "status": row.status,
                    "details": {
                        "id": row.id,
                        "kind": row.kind,
                        "label": row.label,
                        "baseline": _evidence_record(row.baseline, query.evidence_details)
                        if row.baseline
                        else None,
                        "comparison": _evidence_record(row.comparison, query.evidence_details)
                        if row.comparison
                        else None,
                    },
                }
            )
        if report.total > len(report.items):
            limits.append(f"Historical {category} show up to {_BATCHES} comparison examples.")
        if report.baseline.truncated or report.comparison.truncated:
            limits.append(
                "Historical matching used a bounded evidence window for at least one assessment."
            )
        if report.compatibility in {"different_rules", "unavailable"}:
            limits.append(
                "Scope differences or unavailable scope rules limit historical interpretation."
            )
    return rows


def _iso(value: date | datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def collect_intelligence_report(
    conn: DashboardConnection, assessment_id: UUID, query: ReportQuery
) -> dict:
    """Collect the selected report inside the caller's dashboard read transaction."""
    if query.comparison == assessment_id:
        raise DashboardError(422, "invalid_comparison", "Choose two different assessments.")

    now = datetime.now(UTC)
    assessment = DashboardRepository(conn).assessment(assessment_id)
    state, _ = _lifecycle(conn, assessment)
    scope, scope_limited = _scope(conn, assessment)
    binding = {
        "assessment_id": str(assessment_id),
        "state": state or "unavailable",
        "scope_id": str(assessment.scope_id),
        "scope_revision": assessment.revision,
        "scope_status": assessment.scope_status,
        "approved_at": _iso(assessment.approved_at),
        "approval_expires_at": _iso(assessment.expires_at),
        "created_at": _iso(assessment.assessment_started_at),
    }
    selected = query.selected_sections()
    start, end = _iso(query.start), _iso(query.end)
    analytics = analytics_report(
        conn,
        assessment_id,
        AnalyticsQuery(
            start=start,
            end=end,
            page_size=1,
            recent_days=query.recent_days,
            stale_days=query.stale_days,
        ),
        now=now,
    )
    inventory = (
        _inventory(conn, assessment, AssetQuery(start=start, end=end), utc_dates=True)
        if (set(selected) & {"assets", "relationships", "insights"})
        else None
    )

    limits = [
        "Imported observations describe retained evidence and historical audit records.",
        "Current reachability, availability, and removals require independent evidence.",
        "Evidence-quality priority describes review needs. Vulnerability severity is unclassified.",
        "Sensitive original values and unaudited metadata may be omitted or redacted.",
    ]
    if scope_limited and "scope" in selected:
        limits.append(
            "See the pinned scope revision for the complete approval. This report uses an excerpt."
        )
    if state is None:
        limits.append("Assessment lifecycle state is unavailable in this database.")
    if analytics.limits.asset_truncated or analytics.limits.quality_truncated:
        limits.append(
            f"Asset and quality analysis review up to {analytics.limits.asset_window:,} records."
        )
    if not analytics.limits.batch_history_available:
        limits.append("Import batch history is unavailable in this database.")

    summary = {
        "evidence_counts": {
            _CATEGORIES[key]: count for key, count in analytics.distribution.categories.items()
        },
        "asset_inventory_count": analytics.counts["assets"],
        "asset_inventory_truncated": analytics.limits.asset_truncated,
        "import_batches": analytics.counts["batches"],
        "validation_outcomes": analytics.distribution.validation,
        "vulnerability_severity": "Unclassified",
        "review_priorities": list(dict.fromkeys(item.action for item in analytics.insights))[
            :_SUPPORT_REFS
        ],
    }
    sections: dict[str, list[dict]] = {}
    if "overview" in selected:
        sections["overview"] = [summary]
    if "scope" in selected:
        sections["scope"] = [
            {"pinned_scope_id": binding["scope_id"], "revision": assessment.revision, **scope}
        ]

    evidence = {kind: [] for kind in _CATEGORIES.values()}
    evidence_total = analytics.freshness.total
    if "evidence" in selected:
        rows, evidence_total = evidence_window(
            conn,
            assessment,
            EvidenceQuery(start=start, end=end, page=query.page, page_size=query.page_size),
            query.page_size,
            utc_dates=True,
        )
        records = [_evidence_record(row, query.evidence_details) for row in rows]
        sections["evidence"] = records
        for row in records:
            evidence[_CATEGORIES[row["category"]]].append(row)
        if evidence_total > len(records):
            limits.append("Evidence detail rows are paginated. Counts cover the reporting period.")
    if "assets" in selected and inventory is not None:
        sections["assets"] = [
            node.project(identifier).model_dump(mode="json")
            for identifier, node in islice(inventory.nodes.items(), _EXAMPLES)
        ]
        if len(inventory.nodes) > _EXAMPLES:
            limits.append(f"The asset section includes up to {_EXAMPLES} examples.")
    if "relationships" in selected and inventory is not None:
        sections["relationships"] = _relationships(inventory)
        if len(inventory.edges) > _EXAMPLES:
            limits.append(f"The relationship section includes up to {_EXAMPLES} examples.")
    imports = []
    if "provenance" in selected:
        imports = sections["provenance"] = _batches_section(conn, assessment, query)
        if analytics.counts["batches"] > len(imports):
            limits.append(f"Import provenance includes up to {_BATCHES} identifiable batches.")
    audit = []
    if "audit" in selected:
        events, truncated = _timeline(
            conn,
            assessment,
            start=query.start,
            end=query.end,
            include_batches=False,
            limit=_EXAMPLES,
        )
        audit = sections["audit"] = [event.model_dump(mode="json") for event in events]
        if truncated:
            limits.append(f"The audit section includes up to {_EXAMPLES} retained events.")
    if "analytics" in selected:
        sections["analytics"] = [
            {
                "observations_by_source": analytics.distribution.sources,
                "http_status_families": analytics.http_status,
                "port_states": analytics.port_states,
                "directory_status_families": analytics.directory_status,
                "freshness_counts": analytics.freshness.counts,
                "validation_counts": analytics.distribution.validation,
            }
        ]
    if "trends" in selected:
        sections["trends"] = [
            row.model_dump(mode="json") for row in analytics.trends[-_TREND_ROWS:]
        ]
        if analytics.limits.trends_truncated or len(analytics.trends) > _TREND_ROWS:
            limits.append(f"Trend examples cover up to {_TREND_ROWS} retained UTC days.")
    if "quality" in selected:
        sections["quality"] = [_finding(item) for item in analytics.issues]
    if "insights" in selected:
        sections["insights"] = [_finding(item) for item in analytics.insights]
        if inventory is not None:
            sections["insights"].extend(_inventory_insights(inventory))
    comparison_scope = None
    if "comparison" in selected:
        sections["comparison"] = _comparison(conn, assessment_id, query, limits)
        comparison_scope = sections["comparison"][0]["details"]["comparison"]

    method = [
        "Collected from one read-only SQLite snapshot under the pinned scope revision.",
        "Dates are inclusive UTC days. With no range, counts cover all retained records.",
        "Quality and relationship rules use retained observations in the declared review window.",
    ]
    limits = list(dict.fromkeys(limits))
    return {
        "report_schema_version": REPORT_VERSION,
        "report": {
            "report_type": query.report_type,
            "title": REPORT_TITLES[query.report_type],
            "start": start,
            "end": end,
            "sections": list(selected),
            "charts": query.charts,
            "evidence_details": query.evidence_details,
            "comparison": str(query.comparison) if query.comparison is not None else None,
            "comparison_scope_id": comparison_scope["scope_id"] if comparison_scope else None,
            "comparison_scope_revision": comparison_scope["revision"] if comparison_scope else None,
            "page": query.page,
            "page_size": query.page_size,
            "inventory_total": evidence_total,
            "recent_days": query.recent_days,
            "stale_days": query.stale_days,
            "data_sources": list(analytics.distribution.sources),
            "limitations": limits,
        },
        "assessment": binding,
        "authorized_scope": scope
        if "scope" in selected
        else {"acknowledged": scope["acknowledged"]},
        "executive_summary": summary,
        "methodology": method,
        "evidence": evidence,
        "imports": imports,
        "audit": audit,
        "sections": sections,
    }
