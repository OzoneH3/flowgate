"""Generate an offline, dependency-free dashboard with no live data sources."""
import json
from pathlib import Path

FIELDS = {
    "GUEST": ("sec", "window", "daemon_pct", "service_pct", "steal_pct", "rss_mib", "live_mib",
              "alloc_mb_s", "gc_s", "iterator_tables_s", "fallback_tables_s", "fd", "goroutines",
              "pending", "permissions", "rejections_s", "occupancy", "cost_ms", "dt"),
    "ELECTRON": ("sec", "window", "main_pct", "renderer_pct", "main_mib", "renderer_mib",
                 "ui_ms", "rows", "retained", "observed", "dt"),
}


def render(path, tables):
    payload = {}
    for key in ("RUNS", "CHECKS", "PHASES", "COOLDOWN", "DELIVERY", *FIELDS):
        values = []
        for record in tables[key]:
            keys = ("run", *FIELDS[key]) if key in FIELDS else record.keys()
            values.append({k:round(record[k], 4) if type(record[k])==float else record[k] for k in keys})
        payload[key]=values
    data = json.dumps(payload, separators=(",", ":"), allow_nan=False)
    template = Path(__file__).with_name("report.html").read_text(encoding="utf-8")
    path.write_text(template.replace("/*DATA*/", data.replace("<", r"\u003c")), encoding="utf-8")
