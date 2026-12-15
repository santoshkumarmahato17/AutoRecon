"""Render the same local snapshot as HTML, text-native PDF, and CSV."""

import csv
import json
import unicodedata
from html import escape
from io import BytesIO, StringIO
from pathlib import Path

from jinja2 import Environment

from autorecon.core.exceptions import StorageError
from autorecon.reporting.snapshot import EVIDENCE_COLUMNS

_HEADINGS = {
    "hostnames": "Hostname evidence",
    "http": "HTTP observations",
    "ports": "Port observations",
    "directories": "Directory observations",
    "imports": "Import history",
    "audit": "Audit history",
}
REPORT_TITLES = {
    "executive": "Executive Summary",
    "technical": "Technical Assessment Report",
    "inventory": "Evidence Inventory Report",
    "comparison": "Historical Comparison Report",
    "quality": "Data Quality Report",
}
_CSV_COLUMNS = {
    key: tuple(field for field in columns if field != "metadata")
    + (
        ("url", "response_time_ms", "content_type", "tls_reported_valid", "tls_reported_expires_at")
        if key == "http"
        else ()
    )
    + ("import_batch_id", "validation_status")
    for key, columns in EVIDENCE_COLUMNS.items()
}
_CSV_COLUMNS["imports"] = (
    "batch_id",
    "evidence_kind",
    "imported_at",
    "sources",
    "accepted",
    "rejected",
    "duplicates",
    "rejection_reasons",
)
CSV_FILES = ("assessment.csv", *(f"{key}.csv" for key in _CSV_COLUMNS))
_HTML = """
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>AutoRecon | {{ title }}</title>
<style>
:root{color:#162738;background:#eef2f5;font:16px/1.55 system-ui,sans-serif}
body{margin:0}main{max-width:1100px;margin:auto;padding:2rem;overflow-wrap:anywhere}
header{background:#152f45;color:white;padding:2.3rem;border-top:.5rem solid #468e96}
h1{font-size:clamp(1.8rem,5vw,3.2rem);margin:.35rem 0 1rem}
h2{font-size:1.45rem;margin:0 0 .7rem;color:#184960}
section{background:white;margin:1.25rem 0;padding:1.4rem;border:1px solid #d4dde2}
dl{display:grid;grid-template-columns:minmax(10ch,1fr) 3fr;gap:.25em 1em;margin:0}
dt{font-weight:650}dd{margin:0}dt,dd,td{overflow-wrap:anywhere}
.badge{background:#e4eef1;color:#1b4d57;padding:.3em .65em;border-radius:.25em}
.table{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.86rem}
th,td{text-align:left;vertical-align:top;padding:.55rem;border-bottom:1px solid #d4dde2}
th{background:#e7f0f2}td{min-width:7rem;max-width:22rem}
meter{display:block;width:100%;height:1.2rem;accent-color:#368990}
.distribution{list-style:none;padding:0}.distribution li{margin:.65rem 0}
@media(max-width:550px){main{padding:.6rem}header,section{padding:1rem}dl{display:block}dd{margin-bottom:.5rem}}
@media print{body,main,section,header{background:white;color:#162738}main{padding:0}
section{border:0;padding:0}.table{overflow:visible}td{min-width:0;font-size:.68rem}
thead{display:table-header-group}tr{break-inside:avoid}h2{break-after:avoid}
.report-cover{break-after:page}.distribution{print-color-adjust:exact}}
</style></head><body><main>
<header{% if meta.report_id %} class="report-cover"{% endif %}>
<strong>AutoRecon</strong><h1>{{ title }}</h1>
<p>{{ snapshot.assessment.assessment_id }} · {{ snapshot.assessment.state }}
 · schema {{ snapshot.report_schema_version }}</p>
<p>Generated {{ meta.generated_at }} · {{ meta.software_version }}{% if meta.classification %}
 · {{ meta.classification }}{% endif %}</p></header>
{% for heading, values in overview %}
<section><h2>{{ heading }}</h2>
{% if loop.first and not meta.report_id %}
<p><span class="badge">Vulnerability severity: Unclassified</span></p>{% endif %}
<dl>{% for label, value in values %}<dt>{{ label }}</dt><dd>{{ value }}</dd>{% endfor %}</dl>
</section>{% endfor %}
{% if distribution %}
<section><h2>Recorded evidence distribution</h2><ul class="distribution">
{% for label, count in distribution %}<li>{{ label }} · {{ count }}
<meter min="0" max="{{ distribution_max }}" value="{{ count }}" aria-label="{{ label }}"></meter>
</li>{% endfor %}</ul></section>
{% endif %}
{% for heading, columns, records in sections %}
<section><h2>{{ heading }}</h2>
{% if records %}<div class="table"><table><thead><tr>
{% for name in columns %}<th scope="col">{{ name|replace('_', ' ') }}</th>{% endfor %}
</tr></thead><tbody>{% for row in records %}<tr>
{% for name in columns %}<td>{{ display(row.get(name)) }}</td>{% endfor %}
</tr>{% endfor %}</tbody></table></div>
{% else %}<p>No records available.</p>{% endif %}</section>
{% endfor %}
<section><h2>Methodology and limitations</h2><ul>
{% for line in methodology %}<li>{{ line }}</li>{% endfor %}
</ul><p>Snapshot SHA-256: {{ meta.snapshot_sha256 }}</p></section>
</main></body></html>
"""
_HTML_TEMPLATE = Environment(autoescape=True).from_string(_HTML)


def display(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _overview(snapshot: dict) -> list:
    summary = snapshot["executive_summary"]
    advanced = "sections" in snapshot
    if advanced and "overview" not in snapshot["sections"]:
        summary = {"evidence_counts": summary["evidence_counts"]}
    overview = [
        (
            "Executive summary",
            [(key.replace("_", " "), display(value)) for key, value in summary.items()],
        ),
        (
            "Assessment overview",
            [
                (key.replace("_", " "), display(value))
                for key, value in snapshot["assessment"].items()
            ],
        ),
    ]
    if not advanced or "scope" in snapshot["sections"]:
        scope = snapshot["authorized_scope"]
        overview.append(
            (
                "Authorized scope and exclusions",
                [(key.replace("_", " "), display(value)) for key, value in scope.items()],
            )
        )
    return overview


def _sections(snapshot: dict) -> list:
    if "sections" in snapshot:
        return [
            (
                _HEADINGS.get(key, key.replace("_", " ").capitalize()),
                list(dict.fromkeys(column for row in rows for column in row)),
                rows,
            )
            for key, rows in snapshot["sections"].items()
            if key not in {"overview", "scope"}
        ]
    datasets = snapshot["evidence"] | {"imports": snapshot["imports"], "audit": snapshot["audit"]}
    return [(_HEADINGS[key], list(rows[0]) if rows else [], rows) for key, rows in datasets.items()]


def _report_title(metadata: dict) -> str:
    return REPORT_TITLES.get(metadata.get("report_type"), "Security Assessment Report")


def _distribution(snapshot: dict) -> list[tuple[str, int]]:
    if not snapshot.get("report", {}).get("charts"):
        return []
    counts = snapshot["executive_summary"]["evidence_counts"]
    return [
        (_HEADINGS[key], counts[key])
        for key in ("hostnames", "http", "ports", "directories")
        if key in counts
    ]


def _document_overview(snapshot: dict, metadata: dict) -> list:
    overview = _overview(snapshot)
    if "report_id" in metadata:
        dates = metadata["reporting_period"]
        period = (
            f"{dates['start'] or 'Earliest retained date'} through "
            f"{dates['end'] or 'latest retained date'} (UTC)"
            if dates["start"] or dates["end"]
            else "All retained dates"
        )
        details = [
            ("Report ID", metadata["report_id"]),
            ("Reporting period", period),
            ("Data sources", ", ".join(metadata["data_sources"]) or "Unavailable"),
        ]
        if metadata["comparison_assessment_id"]:
            details.extend(
                [
                    ("Comparison assessment", metadata["comparison_assessment_id"]),
                    ("Comparison scope", display(metadata["comparison_scope_id"])),
                    ("Comparison scope revision", display(metadata["comparison_scope_revision"])),
                ]
            )
        overview.insert(0, ("Report details", details))
    return overview


def _methodology(snapshot: dict) -> list[str]:
    return list(
        dict.fromkeys(
            [*snapshot["methodology"], *snapshot.get("report", {}).get("limitations", ())]
        )
    )


def render_html(snapshot: dict, metadata: dict) -> bytes:
    distribution = _distribution(snapshot)
    return _HTML_TEMPLATE.render(
        snapshot=snapshot,
        meta=metadata,
        title=_report_title(metadata),
        overview=_document_overview(snapshot, metadata),
        sections=_sections(snapshot),
        display=display,
        methodology=_methodology(snapshot),
        distribution=distribution,
        distribution_max=max(1, *(count for _, count in distribution)) if distribution else 1,
    ).encode("utf-8")


def _spreadsheet_cell(value: object) -> object:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = display(value)
    if isinstance(value, str):
        first = next(
            (
                char
                for char in value
                if not char.isspace() and unicodedata.category(char) not in {"Cc", "Cf"}
            ),
            "",
        )
        if value.startswith(("\t", "\r", "\n")) or first in set("=+-@＝＋－＠"):
            return "'" + value
    return value


def render_csv(snapshot: dict) -> dict[str, bytes]:
    binding = snapshot["assessment"]
    files = {}
    counts = snapshot["executive_summary"]["evidence_counts"]
    summary = binding | {f"{key}_count": value for key, value in counts.items()}
    summary |= {"vulnerability_severity": "Unclassified"}
    datasets = snapshot["evidence"] | {"imports": snapshot["imports"], "assessment": [summary]}
    for name, rows in datasets.items():
        columns = (
            tuple(summary)
            if name == "assessment"
            else ("assessment_id", "scope_revision", *_CSV_COLUMNS[name])
        )
        stream = StringIO(newline="")
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
        writer.writerow(columns)
        for row in rows:
            bound = row | {
                "assessment_id": binding["assessment_id"],
                "scope_revision": binding["scope_revision"],
            }
            writer.writerow(_spreadsheet_cell(bound.get(column)) for column in columns)
        files[f"{name}.csv"] = stream.getvalue().encode("utf-8-sig")
    return files


def render_intelligence_csv(snapshot: dict, metadata: dict) -> bytes:
    """Write one CSV containing report metadata, selected sections and limitations."""
    stream = StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)

    def row(section: str, record: int, key: str, value: object) -> None:
        writer.writerow(_spreadsheet_cell(cell) for cell in (section, record, key, value))

    writer.writerow(("section", "record", "field", "value"))
    for key, value in metadata.items():
        row("Report metadata", 1, key, value)
    for heading, values in _overview(snapshot):
        for key, value in values:
            row(heading, 1, key, value)
    for heading, columns, records in _sections(snapshot):
        if not records:
            row(heading, 0, "coverage", "No records available.")
        for index, record in enumerate(records, start=1):
            for key in columns:
                row(heading, index, key, record.get(key))
    for index, limitation in enumerate(_methodology(snapshot), start=1):
        row("Methodology and limitations", index, "limitation", limitation)
    return stream.getvalue().encode("utf-8-sig")


def render_pdf(snapshot: dict, metadata: dict) -> bytes:
    try:
        import reportlab
        from reportlab.graphics.shapes import Drawing, Rect, String
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer

        font = TTFont("AutoReconVera", str(Path(reportlab.__file__).parent / "fonts" / "Vera.ttf"))
        pdfmetrics.registerFont(font)
        chars = font.face.charWidths
        body = ParagraphStyle("report-body", fontName=font.fontName, fontSize=9, leading=13)
        title = ParagraphStyle("report-title", parent=body, fontSize=29, leading=36, spaceAfter=14)
        heading = ParagraphStyle(
            "report-heading",
            parent=body,
            fontSize=16,
            leading=21,
            textColor=colors.HexColor("#184960"),
            spaceBefore=15,
            spaceAfter=7,
            keepWithNext=True,
        )

        def paragraph(text: str, style=body):
            safe = "".join(char if ord(char) in chars else f"[U+{ord(char):04X}]" for char in text)
            return Paragraph(escape(safe), style)

        def page(canvas, doc):
            width, height = doc.pagesize
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#28495e"))
            canvas.drawString(doc.leftMargin, height - 30, "AutoRecon | Assessment report")
            canvas.drawRightString(width - doc.rightMargin, 29, f"Page {doc.page}")

        output = BytesIO()
        document = SimpleDocTemplate(
            output,
            title=f"AutoRecon | {_report_title(metadata)}",
            author="AutoRecon",
            topMargin=55,
            bottomMargin=50,
        )
        cover = snapshot["assessment"]
        story = [
            paragraph("AutoRecon", heading),
            paragraph(_report_title(metadata), title),
            paragraph(f"Assessment {cover['assessment_id']}"),
            paragraph(f"Lifecycle: {cover['state']} | Schema: {snapshot['report_schema_version']}"),
            paragraph(f"Generated {metadata['generated_at']} | {metadata['software_version']}"),
        ]
        if metadata["classification"]:
            story.append(paragraph(metadata["classification"]))
        if "report_id" in metadata:
            story.append(paragraph(f"Report ID: {metadata['report_id']}"))
        story += [Spacer(1, 20), paragraph("Report contents", heading)]
        overview = _document_overview(snapshot, metadata)
        story.extend(paragraph(name) for name, _ in overview)
        distribution = _distribution(snapshot)
        if distribution:
            story.append(paragraph("Recorded evidence distribution"))
        story.extend(paragraph(name) for name, _, _ in _sections(snapshot))
        story.extend([paragraph("Methodology and limitations"), PageBreak()])

        def table(headers: tuple[str, str], rows: list) -> LongTable:
            return LongTable(
                [[paragraph(label) for label in headers], *rows],
                colWidths=[document.width * 0.25, document.width * 0.75],
                repeatRows=1,
                splitInRow=1,
                style=[
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dcebee")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#d4dde2")),
                ],
            )

        for name, items in overview:
            story.extend(
                [
                    paragraph(name, heading),
                    table(
                        ("Field", "Value"),
                        [[paragraph(key), paragraph(value)] for key, value in items],
                    ),
                ]
            )
        if distribution:
            story.append(paragraph("Recorded evidence distribution", heading))
            chart = Drawing(document.width, 18 * len(distribution))
            largest = max(1, *(count for _, count in distribution))
            for index, (label, count) in enumerate(distribution, start=1):
                y = chart.height - 18 * index + 3
                chart.add(String(0, y, f"{label}: {count}", fontName=font.fontName, fontSize=9))
                chart.add(
                    Rect(
                        175,
                        y,
                        (document.width - 178) * count / largest,
                        9,
                        fillColor=colors.HexColor("#368990"),
                        strokeColor=None,
                    )
                )
            story.append(chart)
        for name, columns, rows in _sections(snapshot):
            story.append(paragraph(name, heading))
            if rows:
                story.append(
                    table(
                        ("Record", "Evidence details"),
                        [
                            [
                                paragraph(str(index)),
                                [
                                    paragraph(
                                        f"{column.replace('_', ' ')}: {display(row.get(column))}"
                                    )
                                    for column in columns
                                ],
                            ]
                            for index, row in enumerate(rows, start=1)
                        ],
                    )
                )
            else:
                story.append(paragraph("No records available."))
        story.append(paragraph("Methodology and limitations", heading))
        story.extend(paragraph(line) for line in _methodology(snapshot))
        story.append(paragraph(f"Snapshot SHA-256: {metadata['snapshot_sha256']}"))
        document.build(story, onFirstPage=page, onLaterPages=page)
        return output.getvalue()
    except Exception:
        raise StorageError("Could not render the PDF report.") from None
