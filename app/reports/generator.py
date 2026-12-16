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
    table{border-collapse:collapse;width:100%;margin:16px 0 28px}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #e5e8ef}th{color:#667085;font-size:12px;text-transform:uppercase}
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
  {% if summary.mode == "bounded-passive-crawl" %}
  <h2>Crawl coverage</h2>
  <table>
    <tbody>
      <tr><th>Pages discovered</th><td>{{ summary.pages_discovered }}</td><th>SPA routes discovered</th><td>{{ summary.spa_routes_discovered }}</td></tr>
      <tr><th>URLs successful / discovered</th><td>{{ summary.urls_successfully_requested }} / {{ summary.unique_urls }}</td><th>API endpoints discovered / GET-tested</th><td>{{ summary.api_endpoints_discovered }} / {{ summary.api_gets_tested }}</td></tr>
      <tr><th>Parameters / forms / fields examined</th><td>{{ summary.parameters_discovered }} / {{ summary.forms_discovered }} / {{ summary.form_fields_examined }}</td><th>Authenticated / unauthenticated API GETs</th><td>{{ summary.authenticated_endpoints_tested }} / {{ summary.unauthenticated_endpoints_tested }}</td></tr>
      <tr><th>URL coverage</th><td>{{ summary.coverage_percent }}%</td><th>Passive check coverage</th><td>{{ summary.assessment_checks_coverage_percent }}%</td></tr>
      <tr><th>Requests / failures</th><td>{{ summary.requests }} / {{ summary.request_failures }}</td><th>Duration</th><td>{{ summary.duration_seconds }}s</td></tr>
      <tr><th>Request limits</th><td>{{ summary.max_urls }} URLs · depth {{ summary.max_depth }} · {{ summary.max_duration_seconds }}s</td><th>Assessment complete</th><td>{{ "Yes" if summary.scan_complete else "No — checks or routes remain untested" }}</td></tr>
    </tbody>
  </table>
  <p class="muted">{{ summary.coverage_note }}</p>
  {% if summary.checks_skipped %}<h3>Checks intentionally skipped</h3><ul>{% for item in summary.checks_skipped %}<li>{{ item }}</li>{% endfor %}</ul>{% endif %}
  {% if summary.parameters %}<h3>Parameter names (values omitted)</h3><ul>{% for item in summary.parameters %}<li><code>{{ item.location }}</code> · {{ item.name }}</li>{% endfor %}</ul>{% endif %}
  {% if summary.forms %}<h3>Forms and fields (not submitted)</h3><ul>{% for form in summary.forms %}<li><code>{{ form.method }} {{ form.action }}</code> · {{ form.field_count }} fields: {{ form.field_names|join(", ") }}</li>{% endfor %}</ul>{% endif %}
  {% if summary.endpoint_inventory %}<h3>API endpoint inventory</h3><ul>{% for endpoint in summary.endpoint_inventory %}<li><code>{{ endpoint.method }} {{ endpoint.path }}</code> · {{ "auth required observed" if endpoint.auth_required else "auth not observed" }} · {{ endpoint.source }}</li>{% endfor %}</ul>{% endif %}
  {% if summary.unvisited_urls %}<h3>Discovered URLs not successfully requested</h3><ul>{% for url in summary.unvisited_urls %}<li><code>{{ url }}</code></li>{% endfor %}</ul>{% endif %}
  {% if summary.inaccessible_routes %}<h3>Routes returning error status</h3><ul>{% for route in summary.inaccessible_routes %}<li><code>{{ route.status_code }} {{ route.url }}</code></li>{% endfor %}</ul>{% endif %}
  {% if summary.crawl_errors %}<h3>Crawl errors</h3><ul>{% for item in summary.crawl_errors %}<li>{{ item.url }} — {{ item.reason }}</li>{% endfor %}</ul>{% endif %}
  {% endif %}
  <h2>Findings and observations</h2>
  {% if findings %}
    {% for finding in findings %}
    <article data-severity="{{ finding.severity.value }}">
      <strong>{{ finding.severity.value }} · {{ finding.title }}</strong>
      <p>{{ finding.description }}</p>
      <p><code>{{ finding.method }} {{ finding.endpoint }}</code></p>
      {% if finding.parameter %}<p><strong>Parameter:</strong> <code>{{ finding.parameter }}</code></p>{% endif %}
      {% if finding.cwe_id %}<p><strong>CWE:</strong> {{ finding.cwe_id }}{% if finding.cvss_score is not none %} · CVSS {{ finding.cvss_score }}{% endif %}</p>{% endif %}
      {% if finding.impact %}<p><strong>Impact:</strong> {{ finding.impact }}</p>{% endif %}
      <small>{{ finding.status.value }} · {{ finding.confidence }} confidence</small>
      <details><summary>Evidence (sanitized)</summary><pre>{{ finding.evidence.model_dump(mode="json") | tojson(indent=2) }}</pre></details>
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
