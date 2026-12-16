const state = { targets: [], scans: [] };
const byId = (id) => document.getElementById(id);

function toast(message, error = false) {
  const node = document.createElement("div");
  node.className = `toast${error ? " error" : ""}`;
  node.textContent = message;
  byId("toast-region").append(node);
  window.setTimeout(() => node.remove(), 3500);
}

async function api(url, options = {}) {
  const response = await fetch(url, options);
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    const detail = payload?.detail || `Request failed (${response.status})`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return payload;
}

function activateView(name) {
  document.querySelectorAll(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  document.querySelectorAll(".nav-link[data-view]").forEach((link) => link.classList.toggle("active", link.dataset.view === name));
  const active = document.querySelector(`.nav-link[data-view="${name}"]`);
  byId("breadcrumb-current").textContent = active?.textContent.trim() || name;
  history.replaceState(null, "", `#${name}`);
  if (name === "endpoints") loadEndpoints();
  if (name === "findings") loadFindings();
  if (name === "reports") loadReports();
  if (name === "activity") renderHistory();
}

function safeText(value) {
  return value == null || value === "" ? "—" : String(value);
}

function methodBadge(method) {
  const badge = document.createElement("span");
  badge.className = `method-badge ${method.toLowerCase()}`;
  badge.textContent = method;
  return badge;
}

function makeTargetRow(target, compact = false) {
  const row = document.createElement("div");
  row.className = "target-row";
  const symbol = document.createElement("div");
  symbol.className = "target-symbol";
  symbol.textContent = "◎";
  const info = document.createElement("div");
  info.className = "target-info";
  const title = document.createElement("strong");
  title.textContent = target.name;
  const url = document.createElement("small");
  url.textContent = `${target.base_url} · ${target.endpoint_count} endpoints`;
  info.append(title, url);
  row.append(symbol, info);
  if (!compact) {
    const status = document.createElement("span");
    status.className = "target-status";
    status.textContent = "In scope";
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const crawl = document.createElement("button");
    crawl.className = "mini-button scan";
    crawl.textContent = "Crawl";
    crawl.title = "Bounded, same-origin GET crawl; no forms or writes";
    crawl.addEventListener("click", () => crawlTarget(target.id, crawl));
    const inspect = document.createElement("button");
    inspect.className = "mini-button scan";
    inspect.textContent = "Inspect";
    inspect.addEventListener("click", () => inspectTarget(target.id, inspect));
    const importButton = document.createElement("button");
    importButton.className = "mini-button";
    importButton.textContent = "Import spec";
    importButton.addEventListener("click", () => openImport(target.id));
    actions.append(importButton, inspect, crawl);
    row.append(status, actions);
  }
  return row;
}

function makeActivityItem(scan, targetName = "Target") {
  const row = document.createElement("div");
  row.className = "activity-item";
  const marker = document.createElement("div");
  marker.className = "activity-marker";
  marker.textContent = scan.status === "incomplete" ? "!" : "✓";
  const copy = document.createElement("div");
  copy.className = "activity-copy";
  const title = document.createElement("strong");
  const isCrawl = scan.summary?.mode === "bounded-passive-crawl";
  title.textContent = `${targetName} · ${isCrawl ? "bounded crawl" : "read-only inspection"}`;
  const status = document.createElement("small");
  status.textContent = isCrawl
    ? `${scan.summary?.urls_visited ?? 0}/${scan.summary?.unique_urls ?? 0} URLs · ${scan.summary?.api_endpoints_discovered ?? 0} API routes · ${scan.summary?.requests ?? 0} GETs`
    : `${scan.summary?.http_status ?? "—"} response · ${scan.summary?.requests ?? 0} request`;
  copy.append(title, status);
  const time = document.createElement("span");
  time.className = "activity-time";
  time.textContent = new Date(scan.started_at).toLocaleString();
  row.append(marker, copy, time);
  return row;
}

async function refreshDashboard() {
  try {
    const data = await api("/api/dashboard");
    state.targets = data.targets;
    state.scans = data.scans;
    byId("metric-targets").textContent = data.counts.targets;
    byId("metric-endpoints").textContent = data.counts.endpoints;
    byId("metric-findings").textContent = data.counts.findings;
    byId("metric-scans").textContent = data.counts.scans;
    byId("nav-target-count").textContent = data.counts.targets;
    byId("nav-finding-count").textContent = data.counts.findings;
    const overviewTargets = byId("overview-targets");
    overviewTargets.replaceChildren();
    if (state.targets.length) state.targets.slice(0, 4).forEach((target) => overviewTargets.append(makeTargetRow(target, true)));
    else overviewTargets.innerHTML = '<div class="empty-state compact">No targets yet. Add a local service to begin.</div>';
    renderTargetList();
    renderHistory();
    renderTargetFilters();
  } catch (error) {
    toast(error.message, true);
  }
}

function renderTargetList() {
  const list = byId("target-list");
  list.replaceChildren();
  if (!state.targets.length) {
    list.innerHTML = '<div class="empty-state">No targets registered. Add a loopback service to get started.</div>';
    return;
  }
  state.targets.forEach((target) => list.append(makeTargetRow(target)));
}

function renderHistory() {
  const list = byId("overview-activity");
  const historyList = byId("history-list");
  const targets = new Map(state.targets.map((target) => [target.id, target.name]));
  const rows = state.scans.map((scan) => makeActivityItem(scan, targets.get(scan.target_id)));
  if (list) {
    list.replaceChildren();
    if (rows.length) rows.slice(0, 4).forEach((row) => list.append(row.cloneNode(true)));
    else list.innerHTML = '<div class="empty-state compact">Your activity will appear here.</div>';
  }
  if (historyList) {
    historyList.replaceChildren();
    if (rows.length) rows.forEach((row) => historyList.append(row));
    else historyList.innerHTML = '<div class="empty-state">No inspections completed.</div>';
  }
}

function renderTargetFilters() {
  const select = byId("target-filter");
  if (!select) return;
  const selected = select.value;
  select.replaceChildren(new Option("All targets", ""));
  state.targets.forEach((target) => select.add(new Option(target.name, target.id)));
  select.value = selected;
  const importTarget = byId("import-target");
  if (importTarget) {
    const current = importTarget.value;
    importTarget.replaceChildren();
    state.targets.forEach((target) => importTarget.add(new Option(target.name, target.id)));
    if (state.targets.some((target) => target.id === current)) importTarget.value = current;
  }
  ["endpoint-target", "suggestions-target", "har-target"].forEach((id) => {
    const targetSelect = byId(id);
    if (!targetSelect) return;
    const current = targetSelect.value;
    targetSelect.replaceChildren();
    state.targets.forEach((target) => targetSelect.add(new Option(target.name, target.id)));
    if (state.targets.some((target) => target.id === current)) targetSelect.value = current;
    else if (byId("target-filter").value) targetSelect.value = byId("target-filter").value;
  });
}

async function loadEndpoints() {
  const query = new URLSearchParams();
  if (byId("endpoint-search").value) query.set("search", byId("endpoint-search").value);
  if (byId("method-filter").value) query.set("method", byId("method-filter").value);
  if (byId("target-filter").value) query.set("target_id", byId("target-filter").value);
  try {
    const endpoints = await api(`/api/endpoints?${query}`);
    const rows = byId("endpoint-rows");
    rows.replaceChildren();
    if (!endpoints.length) {
      const empty = document.createElement("tr");
      empty.innerHTML = '<td colspan="6" class="empty-cell">No endpoints match. Import a spec, add a custom route, or restore common suggestions.</td>';
      rows.append(empty);
      return;
    }
    endpoints.forEach((endpoint) => {
      const row = document.createElement("tr");
      const method = document.createElement("td");
      method.append(methodBadge(endpoint.method));
      const path = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = endpoint.path;
      path.append(code);
      const operation = document.createElement("td");
      operation.textContent = endpoint.summary || endpoint.operation_id || "—";
      const source = document.createElement("td");
      const sourceBadge = document.createElement("span");
      sourceBadge.className = `source-badge ${endpoint.source}`;
      sourceBadge.textContent = endpoint.source === "openapi"
        ? "OpenAPI"
        : endpoint.source === "custom" ? "Custom" : endpoint.source === "crawl" ? "Crawl" : "Suggested";
      source.append(sourceBadge);
      const auth = document.createElement("td");
      auth.className = "auth-badge";
      auth.textContent = endpoint.auth_required ? "Required" : "Not declared";
      const params = document.createElement("td");
      params.textContent = `${endpoint.query_parameters.length + endpoint.header_parameters.length} params${endpoint.body_required ? " · body" : ""}`;
      row.append(method, path, operation, source, auth, params);
      rows.append(row);
    });
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadFindings() {
  const query = new URLSearchParams();
  if (byId("severity-filter").value) query.set("severity", byId("severity-filter").value);
  try {
    const findings = await api(`/api/findings?${query}`);
    const list = byId("finding-list");
    list.replaceChildren();
    if (!findings.length) {
      list.innerHTML = '<div class="empty-state">No observations for this filter.</div>';
      return;
    }
    findings.forEach((finding) => {
      const card = document.createElement("article");
      card.className = "finding-card";
      const mark = document.createElement("div");
      mark.className = `severity-mark ${finding.severity.toLowerCase()}`;
      const main = document.createElement("div");
      main.className = "finding-main";
      const title = document.createElement("div");
      title.className = "finding-title";
      const strong = document.createElement("strong");
      strong.textContent = finding.title;
      const badge = document.createElement("span");
      badge.className = `severity-label ${finding.severity.toLowerCase()}`;
      badge.textContent = finding.severity;
      title.append(strong, badge);
      const description = document.createElement("p");
      description.textContent = finding.description;
      const meta = document.createElement("div");
      meta.className = "finding-meta";
      const metadata = [
        finding.method + " " + finding.endpoint,
        finding.parameter ? `Parameter: ${finding.parameter}` : null,
        finding.cwe_id,
        finding.cvss_score == null ? null : `CVSS ${finding.cvss_score}`,
        `${finding.confidence} confidence`,
        finding.status,
      ].filter(Boolean);
      metadata.forEach((item) => {
        const span = document.createElement("span");
        span.textContent = item;
        meta.append(span);
      });
      main.append(title, description, meta);
      if (finding.impact) {
        const impact = document.createElement("p");
        impact.textContent = `Impact: ${finding.impact}`;
        main.append(impact);
      }
      if (finding.remediation) {
        const remediation = document.createElement("p");
        remediation.textContent = `Remediation: ${finding.remediation}`;
        main.append(remediation);
      }
      const evidence = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Sanitized evidence";
      const evidenceText = document.createElement("pre");
      evidenceText.textContent = JSON.stringify(finding.evidence, null, 2);
      evidence.append(summary, evidenceText);
      main.append(evidence);
      card.append(mark, main);
      list.append(card);
    });
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadReports() {
  try {
    const reports = await api("/api/reports");
    const list = byId("report-list");
    list.replaceChildren();
    if (!reports.length) {
      list.innerHTML = '<div class="empty-state">Reports will be listed here after an inspection.</div>';
      return;
    }
    reports.forEach((report) => {
      const row = document.createElement("div");
      row.className = "report-row";
      const icon = document.createElement("div");
      icon.className = "report-file";
      icon.textContent = "▤";
      const main = document.createElement("div");
      main.className = "report-main";
      const name = document.createElement("strong");
      name.textContent = report.target_name;
      const meta = document.createElement("small");
      const summary = report.summary || {};
      const detail = summary.mode === "bounded-passive-crawl"
        ? `${summary.urls_visited ?? 0}/${summary.unique_urls ?? 0} URLs · ${summary.api_endpoints_discovered ?? 0} API routes`
        : `${summary.http_status ?? "—"} status`;
      meta.textContent = `${new Date(report.started_at).toLocaleString()} · ${detail} · reports/generated/`;
      main.append(name, meta);
      const links = document.createElement("div");
      links.className = "report-links";
      [["JSON", report.json_url], ["HTML", report.html_url]].forEach(([label, href]) => {
        const link = document.createElement("a");
        link.className = "mini-button";
        link.href = href;
        link.textContent = label;
        link.setAttribute("download", "");
        links.append(link);
      });
      row.append(icon, main, links);
      list.append(row);
    });
  } catch (error) {
    toast(error.message, true);
  }
}

async function inspectTarget(id, button) {
  button.disabled = true;
  const original = button.textContent;
  button.textContent = "Inspecting…";
  try {
    const result = await api(`/api/targets/${id}/inspect`, { method: "POST" });
    toast(`Inspection saved · HTTP ${result.scan.summary.http_status}`);
    await refreshDashboard();
    await loadFindings();
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

async function crawlTarget(id, button) {
  button.disabled = true;
  const original = button.textContent;
  button.textContent = "Crawling…";
  try {
    const result = await api(`/api/targets/${encodeURIComponent(id)}/crawl`, { method: "POST" });
    const summary = result.scan.summary;
    toast(`Crawl saved · ${summary.urls_visited}/${summary.unique_urls} URLs · ${summary.api_endpoints_discovered} API routes`);
    await refreshDashboard();
    await loadFindings();
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

function openImport(targetId = "") {
  renderTargetFilters();
  if (!state.targets.length) {
    toast("Add a local target before importing a specification.", true);
    return;
  }
  if (targetId) byId("import-target").value = targetId;
  byId("import-error").textContent = "";
  byId("import-dialog").showModal();
}

function openEndpointDialog() {
  if (!state.targets.length) {
    toast("Add a local target before adding endpoints.", true);
    return;
  }
  renderTargetFilters();
  byId("endpoint-error").textContent = "";
  byId("endpoint-dialog").showModal();
}

function openSuggestionsDialog() {
  if (!state.targets.length) {
    toast("Add a local target before adding common endpoints.", true);
    return;
  }
  renderTargetFilters();
  byId("suggestions-error").textContent = "";
  byId("suggestions-dialog").showModal();
}

function openHarDialog() {
  if (!state.targets.length) {
    toast("Add a local target before analyzing a traffic capture.", true);
    return;
  }
  renderTargetFilters();
  byId("har-error").textContent = "";
  byId("har-dialog").showModal();
}

async function reviewInventory(button) {
  const targetId = byId("target-filter").value;
  if (!targetId) {
    toast("Select one target in the inventory filter before running a spec review.", true);
    return;
  }
  button.disabled = true;
  const original = button.textContent;
  button.textContent = "Reviewing…";
  try {
    const result = await api(`/api/targets/${encodeURIComponent(targetId)}/review-inventory`, {
      method: "POST",
    });
    toast(`Static review saved · ${result.findings.length} review prompts · 0 requests`);
    await refreshDashboard();
    activateView("findings");
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

byId("target-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const form = new FormData(formNode);
  byId("target-error").textContent = "";
  try {
    await api("/api/targets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: form.get("name"), base_url: form.get("base_url") }),
    });
    byId("target-dialog").close();
    formNode.reset();
    toast("Local target added.");
    await refreshDashboard();
    activateView("targets");
  } catch (error) {
    byId("target-error").textContent = error.message;
  }
});

byId("import-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const form = new FormData(formNode);
  byId("import-error").textContent = "";
  try {
    const result = await api(`/api/targets/${encodeURIComponent(form.get("target_id"))}/import`, { method: "POST", body: form });
    byId("import-dialog").close();
    formNode.reset();
    toast(`Imported ${result.imported} endpoints.`);
    await refreshDashboard();
    activateView("endpoints");
  } catch (error) {
    byId("import-error").textContent = error.message;
  }
});

byId("endpoint-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const form = new FormData(formNode);
  byId("endpoint-error").textContent = "";
  try {
    await api(`/api/targets/${encodeURIComponent(form.get("target_id"))}/endpoints`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: form.get("method"),
        path: form.get("path"),
        summary: form.get("summary"),
        auth_required: form.has("auth_required"),
        body_required: form.has("body_required"),
      }),
    });
    byId("endpoint-dialog").close();
    formNode.reset();
    toast("Custom endpoint added to inventory.");
    await refreshDashboard();
    activateView("endpoints");
  } catch (error) {
    byId("endpoint-error").textContent = error.message;
  }
});

byId("suggestions-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const form = new FormData(formNode);
  byId("suggestions-error").textContent = "";
  try {
    const result = await api(
      `/api/targets/${encodeURIComponent(form.get("target_id"))}/endpoint-suggestions`,
      { method: "POST" },
    );
    byId("suggestions-dialog").close();
    toast(`Added ${result.added} common endpoint suggestions.`);
    await refreshDashboard();
    activateView("endpoints");
  } catch (error) {
    byId("suggestions-error").textContent = error.message;
  }
});

byId("har-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const form = new FormData(formNode);
  const targetId = form.get("target_id");
  byId("har-error").textContent = "";
  try {
    const result = await api(`/api/targets/${encodeURIComponent(targetId)}/analyze-har`, {
      method: "POST",
      body: form,
    });
    byId("har-dialog").close();
    formNode.reset();
    toast(`Offline analysis saved · ${result.scan.summary.observed_requests} observations · 0 network requests`);
    await refreshDashboard();
    activateView("findings");
  } catch (error) {
    byId("har-error").textContent = error.message;
  }
});

document.querySelectorAll(".nav-link[data-view]").forEach((link) => link.addEventListener("click", () => activateView(link.dataset.view)));
document.querySelectorAll("[data-view-link]").forEach((link) => link.addEventListener("click", () => activateView(link.dataset.viewLink)));
document.querySelectorAll("[data-action='add-target']").forEach((button) => button.addEventListener("click", () => byId("target-dialog").showModal()));
document.querySelectorAll("[data-action='import-spec']").forEach((button) => button.addEventListener("click", () => openImport()));
document.querySelectorAll("[data-action='add-endpoint']").forEach((button) => button.addEventListener("click", openEndpointDialog));
document.querySelectorAll("[data-action='add-suggestions']").forEach((button) => button.addEventListener("click", openSuggestionsDialog));
document.querySelectorAll("[data-action='review-inventory']").forEach((button) => button.addEventListener("click", () => reviewInventory(button)));
document.querySelectorAll("[data-action='analyze-har']").forEach((button) => button.addEventListener("click", openHarDialog));
document.querySelectorAll("[data-close-dialog]").forEach((button) => button.addEventListener("click", () => button.closest("dialog").close()));
byId("refresh-button").addEventListener("click", refreshDashboard);
byId("endpoint-search").addEventListener("input", () => {
  window.clearTimeout(window.endpointSearchTimer);
  window.endpointSearchTimer = window.setTimeout(loadEndpoints, 180);
});
["method-filter", "target-filter"].forEach((id) => byId(id).addEventListener("change", loadEndpoints));
byId("severity-filter").addEventListener("change", loadFindings);
document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    activateView("endpoints");
    byId("endpoint-search").focus();
  }
});

const initialView = location.hash.slice(1);
if (["overview", "targets", "endpoints", "findings", "activity", "reports", "settings"].includes(initialView)) {
  activateView(initialView);
}
refreshDashboard();
