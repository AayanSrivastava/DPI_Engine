"""Build and render the analysis report."""
from collections import defaultdict
from typing import Dict, List


def build_report(counters: Dict[str, int], summaries: List[dict], workers: int = 1) -> dict:
    total = counters.get("total_packets", 0)
    apps = defaultdict(lambda: {"packets": 0, "flows": 0, "bytes": 0})
    domains = {}
    blocked = []
    for s in summaries:
        a = apps[s["app"]]
        a["packets"] += s["packets"]
        a["flows"] += 1
        a["bytes"] += s["bytes"]
        if s["domain"]:
            domains[(s["domain"], s["app"])] = {"domain": s["domain"], "app": s["app"]}
        if s["blocked"]:
            blocked.append(s)
    app_rows = [
        {"app": name, **vals, "percent": round(100.0 * vals["packets"] / total, 1) if total else 0.0}
        for name, vals in sorted(apps.items(), key=lambda kv: (-kv[1]["packets"], kv[0]))
    ]
    return {
        "workers": workers,
        "counters": dict(counters),
        "apps": app_rows,
        "domains": sorted(domains.values(), key=lambda d: (d["app"], d["domain"])),
        "blocked_flows": sorted(blocked, key=lambda s: (s["client"], s["server"])),
    }


def format_text(report: dict) -> str:
    c = report["counters"]
    lines = [
        "=" * 64,
        "  DPI ENGINE REPORT",
        "=" * 64,
        f"  Workers:        {report['workers']}",
        f"  Total packets:  {c['total_packets']:>8}    Total bytes: {c['total_bytes']}",
        f"  TCP: {c['tcp']}   UDP: {c['udp']}   Other IP: {c['other_ip']}   "
        f"Non-IP: {c['non_ip']}   Malformed: {c['malformed']}",
        f"  Forwarded:      {c['forwarded']:>8}",
        f"  Dropped:        {c['dropped']:>8}",
        "",
        "  APPLICATION BREAKDOWN (by packets)",
        "  " + "-" * 60,
    ]
    for row in report["apps"]:
        bar = "#" * max(1, round(row["percent"] / 5)) if row["packets"] else ""
        lines.append(f"  {row['app']:<12} {row['packets']:>6} pkts {row['percent']:>5.1f}%  "
                     f"{row['flows']:>3} flows  {bar}")
    if report["domains"]:
        lines += ["", "  DETECTED DOMAINS", "  " + "-" * 60]
        lines += [f"  {d['domain']}  ->  {d['app']}" for d in report["domains"]]
    if report["blocked_flows"]:
        lines += ["", "  BLOCKED FLOWS", "  " + "-" * 60]
        for f in report["blocked_flows"]:
            target = f["domain"] or f["server"]
            lines.append(f"  {f['client']} -> {target}  [{f['app']}]  "
                         f"dropped {f['dropped']}/{f['packets']} pkts  ({f['block_reason']})")
    lines.append("=" * 64)
    return "\n".join(lines)
