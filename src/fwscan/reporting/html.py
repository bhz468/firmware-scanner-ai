"""HTML report generator — visual, self-contained report for browser viewing."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fwscan import __version__
from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity, summarize

log = get_logger("html")

# Severity badge colors
SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#ca8a04",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
    Severity.UNKNOWN: "#9ca3af",
}


async def generate_html(
    findings: list[Finding],
    output_path: Path,
    firmware_name: str = "unknown",
    scan_duration: float = 0.0,
) -> Path:
    """Generate a self-contained HTML report."""
    try:
        from jinja2 import Template
    except ImportError:
        # Fallback: simple HTML without Jinja2
        return _generate_simple_html(findings, output_path, firmware_name, scan_duration)

    summary = summarize(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    template = Template(HTML_TEMPLATE)
    html = template.render(
        firmware_name=firmware_name,
        version=__version__,
        generated_at=now,
        scan_duration=round(scan_duration, 1),
        findings=findings,
        summary=summary,
        severity_colors=SEVERITY_COLORS,
        Severity=Severity,
        total=len(findings),
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)

    log.info("html_report_generated", path=str(output_path), findings=len(findings))
    return output_path


def _generate_simple_html(
    findings: list[Finding],
    output_path: Path,
    firmware_name: str,
    scan_duration: float,
) -> Path:
    """Fallback HTML generation without Jinja2."""
    summary = summarize(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    rows = ""
    for f in sorted(findings, key=lambda x: x.risk_score, reverse=True):
        color = SEVERITY_COLORS.get(f.severity, "#6b7280")
        rows += f"""<tr>
            <td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">{f.severity.name}</span></td>
            <td>{f.title}</td>
            <td>{f.description}</td>
            <td>{f.file_path}</td>
            <td>{f.confidence:.0%}</td>
            <td>{f.remediation or "-"}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>fwscan report — {firmware_name}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;background:#0f172a;color:#e2e8f0}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #334155;padding:8px;text-align:left}}
th{{background:#1e293b}}h1{{color:#38bdf8}}.summary{{display:flex;gap:1rem;margin:1rem 0}}</style></head>
<body><h1>fwscan v{__version__}</h1>
<p>Firmware: {firmware_name} | Generated: {now} | Duration: {scan_duration:.1f}s</p>
<div class="summary">
<span>Critical: {summary.get("critical", 0)}</span>
<span>High: {summary.get("high", 0)}</span>
<span>Medium: {summary.get("medium", 0)}</span>
<span>Low: {summary.get("low", 0)}</span>
<span>Total: {summary.get("total", 0)}</span></div>
<table><tr><th>Severity</th><th>Title</th><th>Description</th><th>File</th><th>Confidence</th><th>Remediation</th></tr>
{rows}</table></body></html>"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)

    log.info("html_report_generated", path=str(output_path), mode="simple")
    return output_path


# ---------------------------------------------------------------------------
# Jinja2 HTML template
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fwscan report — {{ firmware_name }}</title>
<style>
  :root { --bg: #0f172a; --surface: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 2rem; line-height: 1.6; }
  h1 { color: var(--accent); font-size: 1.8rem; margin-bottom: 0.25rem; }
  .meta { color: var(--muted); font-size: 0.9rem; margin-bottom: 1.5rem; }
  .summary { display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 2rem; }
  .badge { padding: 0.5rem 1rem; border-radius: 8px; font-weight: 600; font-size: 1.1rem; color: #fff; }
  .findings { display: flex; flex-direction: column; gap: 1rem; }
  .finding { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; }
  .finding-header { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; }
  .severity-tag { padding: 2px 10px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; color: #fff; text-transform: uppercase; letter-spacing: 0.5px; }
  .finding-title { font-weight: 600; font-size: 1rem; }
  .confidence { color: var(--muted); font-size: 0.85rem; margin-left: auto; }
  .finding-desc { color: var(--muted); font-size: 0.9rem; margin-bottom: 0.5rem; }
  .finding-file { font-family: monospace; font-size: 0.8rem; color: var(--accent); margin-bottom: 0.5rem; }
  .remediation { background: #0f291e; border-left: 3px solid #22c55e; padding: 0.5rem 0.75rem; font-size: 0.85rem; color: #86efac; border-radius: 0 4px 4px 0; }
  .ai-meta { font-size: 0.8rem; color: var(--muted); margin-top: 0.5rem; }
  .filter-bar { margin-bottom: 1.5rem; display: flex; gap: 0.5rem; flex-wrap: wrap; }
  .filter-btn { background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 0.4rem 0.8rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }
  .filter-btn:hover, .filter-btn.active { background: var(--accent); color: var(--bg); border-color: var(--accent); }
</style>
</head>
<body>

<h1>fwscan v{{ version }}</h1>
<p class="meta">Firmware: {{ firmware_name }} &middot; {{ generated_at }} &middot; Scan: {{ scan_duration }}s &middot; {{ total }} findings</p>

<div class="summary">
  {% for sev_name, count in summary.items() %}
    {% if sev_name != 'total' and count > 0 %}
      <div class="badge" style="background: {{ severity_colors.get(Severity[sev_name.upper()], '#6b7280') }}">
        {{ sev_name.upper() }}: {{ count }}
      </div>
    {% endif %}
  {% endfor %}
  <div class="badge" style="background: #475569">TOTAL: {{ total }}</div>
</div>

<div class="filter-bar">
  <button class="filter-btn active" onclick="filterFindings('all')">All</button>
  <button class="filter-btn" onclick="filterFindings('critical')">Critical</button>
  <button class="filter-btn" onclick="filterFindings('high')">High</button>
  <button class="filter-btn" onclick="filterFindings('medium')">Medium</button>
  <button class="filter-btn" onclick="filterFindings('low')">Low</button>
</div>

<div class="findings" id="findings">
  {% for f in findings|sort(attribute='risk_score', reverse=True) %}
  <div class="finding" data-severity="{{ f.severity.name|lower }}">
    <div class="finding-header">
      <span class="severity-tag" style="background: {{ severity_colors.get(f.severity, '#6b7280') }}">{{ f.severity.name }}</span>
      <span class="finding-title">{{ f.title }}</span>
      <span class="confidence">{{ (f.confidence * 100)|round|int }}% confidence</span>
    </div>
    <div class="finding-desc">{{ f.description }}</div>
    <div class="finding-file">{{ f.file_path }}</div>
    {% if f.remediation %}
    <div class="remediation">💡 {{ f.remediation }}</div>
    {% endif %}
    {% if f.metadata %}
    <div class="ai-meta">
      {% if f.metadata.get('semantic_similarity') is not none %}🤖 Semantic similarity: {{ f.metadata.semantic_similarity }}{% endif %}
      {% if f.metadata.get('anomaly_score') is not none %} · Anomaly score: {{ f.metadata.anomaly_score }}{% endif %}
      {% if f.metadata.get('classifier_raw') is not none %} · Classifier: {{ f.metadata.classifier_raw }}{% endif %}
    </div>
    {% endif %}
  </div>
  {% endfor %}
</div>

<script>
function filterFindings(level) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.finding').forEach(el => {
    el.style.display = (level === 'all' || el.dataset.severity === level) ? '' : 'none';
  });
}
</script>
</body>
</html>"""
