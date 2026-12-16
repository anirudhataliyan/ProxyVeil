from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from jinja2 import Environment, select_autoescape

from app.core.config import project_root
from app.models.finding import Finding

_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ProxyVeil report - {{ target.name }}</title>
  <style>
    body{font:16px/1.55 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#182034}
    h1{margin-bottom:4px}small,.muted{color:#667085}.summary{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}
    .card{padding:16px 20px;border:1px solid #e5e8ef;border-radius:12px;min-width:120px}
    article{border:1px solid #e5e8ef;border-left:4px solid #aeb8ca;border-radius:10px;padding:16px 20px;margin:14px 0}
    article[data-severity="High"],article[data-severity="Critical"]{border-left-color:#e35d6a}
    article[data-severity="Medium"]{border-left-color:#e9a23b}
    code{background:#f1f3f8;padding:2px 6px;border-radius:4px}
  </style>
</head>
<body>
  <h1>ProxyVeil assessment report</h1>
  <p class="muted">{{ target.name }} · {{ target.base_url }} · {{ generated_at }}</p>
  <section class="summary">
    <div class="card"><strong>{{ summary.observed_requests if summary.observed_requests is defined else summary.requests }}</strong><br><small>{{ "Captured requests" if summary.observed_requests is defined else "Network requests sent" }}</small></div>
    <div class="card"><strong>{{ summary.endpoints }}</strong><br><small>Inventoried endpoints</small></div>
    <div class="card"><strong>{{ findings|length }}</strong><br><small>Observations</small></div>
  </section>
  <h2>Findings and observations</h2>
  {% if findings %}
    {% for finding in findings %}
    <article data-severity="{{ finding.severity.value }}">
      <strong>{{ finding.severity.value }} · {{ finding.title }}</strong>
      <p>{{ finding.description }}</p>
      <p><code>{{ finding.method }} {{ finding.endpoint }}</code></p>
      <small>{{ finding.status.value }} · {{ finding.confidence }} confidence</small>
      {% if finding.remediation %}<p><strong>Recommendation:</strong> {{ finding.remediation }}</p>{% endif %}
    </article>
    {% endfor %}
  {% else %}
    <p>No observations were recorded.</p>
  {% endif %}
  <p class="muted">Observations are review prompts, not confirmed vulnerabilities. HAR analysis runs offline and sends no requests. Static inventory reviews send no requests; passive inspections are read-only and do not establish exploitability.</p>
</body>
</html>"""

_environment = Environment(autoescape=select_autoescape(default=True))


def report_directory() -> Path:
    directory = project_root() / "reports" / "generated"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def write_report(
    *,
    target: dict[str, str],
    scan_id: str,
    summary: dict[str, Any],
    findings: list[Finding],
) -> tuple[str, str]:
    generated_at = datetime.now(UTC).isoformat()
    report = {
        "report_id": scan_id,
        "generated_at": generated_at,
        "target": target,
        "summary": summary,
        "findings": [finding.model_dump(mode="json") for finding in findings],
    }
    directory = report_directory()
    json_name = f"proxyveil-{scan_id}.json"
    html_name = f"proxyveil-{scan_id}.html"
    (directory / json_name).write_text(json.dumps(report, indent=2), encoding="utf-8")
    template = _environment.from_string(_HTML_TEMPLATE)
    (directory / html_name).write_text(
        template.render(
            target=target,
            summary=summary,
            findings=findings,
            generated_at=generated_at,
        ),
        encoding="utf-8",
    )
    return json_name, html_name
