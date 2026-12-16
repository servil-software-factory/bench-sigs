#!/usr/bin/env python3
"""Canonical performance-metrics generator & downstream view synchronizer for bench-sigs.

Reads one canonical `results/<run>/raw/*.tsv` directory, writes `docs/metrics.json`
(single machine-readable source of truth), and deterministically syncs or checks:
  - `docs/pareto-3way.html` (and the legacy PQ preview if present)
  - classical baselines in `docs/slincs-matched-pareto-3way.html` from its own run
  - `README.md` (between `<!-- BEGIN:CANONICAL_7HOST_TABLE -->` markers)
  - optional `--blincs-paper PATH` (`docs/index.html`: SCHEMES JSON, table, prose)

Usage:
    python3 tools/sync_perf_views.py --results results/2026-12-11-blincs-128-0180 [--blincs-paper /path/to/blincs-paper]
    python3 tools/sync_perf_views.py --results results/2026-12-11-blincs-128-0180 --check [--blincs-paper /path/to/blincs-paper]
    python3 tools/sync_perf_views.py --self-test
    python3 tools/test_pareto.py
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import re
import statistics
import sys
import tempfile
from pathlib import Path

# Use the adjacent dashboard generator even when run as an isolated script (python -I).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_map import CONTENDER_INFO

HOSTS = [
    ("apple-m6", "Apple M6", "bare metal"),
    ("apple-m4", "Apple M4", "bare metal"),
    ("x86-9700x", "Ryzen 7 9700X", "Zen 5 AVX-512"),
    ("x86-epyc-9255", "EPYC 9255", "Zen 5 AVX-512"),
    ("x86-icelake", "Xeon Gold 6330", "Ice Lake AVX-512"),
    ("x86-avx2", "2× EPYC 7443", "Zen 3 AVX2"),
    ("arm-vm", "AmpereOne (VM)", "ARM64 VM"),
]

HASH_CONTENDERS = [
    ("blincs_128", "**BLINCS**", True),
    ("bonsai_regular", "Bonsai (Regular)", False),
    ("bonsai_custody", "Bonsai (Custody)", False),
    ("leansphincs", "leanSPHINCS", False),
    ("slh_dsa_sha2_128f", "SLH-DSA-128f", False),
    ("slh_dsa_sha2_128s", "SLH-DSA-128s", False),
]

PARETO_ID_TO_CONTENDER = {
    "blincs": "blincs_128",
    "leansphincs": "leansphincs",
    "bonsai": "bonsai_regular",
    "slh128s": "slh_dsa_sha2_128s",
    "slh128f": "slh_dsa_sha2_128f",
    "faest": "faest_em_128s",
    "mldsa": "mldsa44_vg",
    "fndsa": "fndsa512",
}


def parse_host_tsv(path: Path) -> tuple[dict[str, dict[str, dict[str, float]]], dict[str, dict[str, str]]]:
    """Return (medians_us[contender][workload][point], meta[contender])."""
    samples: dict[tuple[str, str, str], list[float]] = {}
    meta: dict[str, dict[str, str]] = {}
    cur_c: str | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("===") or line.startswith("contender\t"):
            continue
        if line.startswith("#meta\t"):
            parts = line.split("\t", 2)
            if len(parts) == 3:
                k, v = parts[1], parts[2]
                if k == "contender":
                    cur_c = v
                    meta.setdefault(cur_c, {})
                elif cur_c is not None:
                    meta[cur_c][k] = v
            continue
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        c, wl, pt, calls, wall_ns = parts[0], parts[1], parts[2], int(parts[4]), float(parts[5])
        if calls > 0:
            samples.setdefault((c, wl, pt), []).append(wall_ns / calls / 1000.0)
    out: dict[str, dict[str, dict[str, float]]] = {}
    for (c, wl, pt), vals in samples.items():
        out.setdefault(c, {}).setdefault(wl, {})[pt] = round(statistics.median(vals), 3)
    return out, meta


def fmt_time_us(us: float, compact: bool = False) -> str:
    if us >= 1_000_000.0:
        return f"{us / 1_000_000.0:.2f} s"
    if us >= 1_000.0:
        ms = us / 1_000.0
        if compact:
            if ms >= 100.0:
                return f"{ms:.0f} ms"
            if ms >= 10.0:
                return f"{ms:.1f} ms"
            return f"{ms:.2f} ms"
        return f"{ms:.2f} ms"
    if compact:
        if us >= 100.0:
            return f"{us:.0f} µs"
        if us >= 10.0:
            return f"{us:.1f} µs"
        return f"{us:.2f} µs"
    return f"{us:.2f} µs"


def build_metrics(results_dir: Path) -> dict:
    raw = results_dir / "raw"
    hosts_data = {}
    provenance = {}
    for hkey, hlabel, harch in HOSTS:
        p = raw / f"{hkey}.tsv"
        if not p.is_file():
            raise FileNotFoundError(f"missing raw TSV: {p}")
        meds, meta = parse_host_tsv(p)
        hosts_data[hkey] = {"label": hlabel, "arch": harch, "contenders": meds}
        if not provenance:
            provenance = meta
    return {
        "schema": "ssf.bench-sigs.metrics.v1",
        "results_dir": results_dir.name,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "canonical_url": "https://servil-software-factory.github.io/bench-sigs/metrics.json",
        "provenance": provenance,
        "hosts": hosts_data,
    }


def render_readme_table(metrics: dict) -> str:
    lines = [
        f"<!-- BEGIN:CANONICAL_7HOST_TABLE source={metrics['results_dir']} -->",
        "*(Auto-generated by `python3 tools/sync_perf_views.py` from `docs/metrics.json` — do not hand-edit.)*",
        "",
        "| Machine | Scheme | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for hkey, hlabel, harch in HOSTS:
        cdict = metrics["hosts"][hkey]["contenders"]
        first = True
        for cid, cname, bold in HASH_CONTENDERS:
            if cid not in cdict:
                continue
            m = cdict[cid]
            kg = fmt_time_us(m["keygen"]["seed"])
            s64 = fmt_time_us(m["sign"]["64 B"])
            v64 = fmt_time_us(m["verify"]["64 B"])
            s1m = fmt_time_us(m["sign"]["1 MiB"])
            v1m = fmt_time_us(m["verify"]["1 MiB"])
            if bold:
                kg, s64, v64, s1m, v1m = (f"**{x}**" for x in (kg, s64, v64, s1m, v1m))
            mcol = f"**{hlabel}** *({harch})*" if first else "    "
            first = False
            lines.append(f"| {mcol} | {cname} | {kg} | {s64} | {v64} | {s1m} | {v1m} |")
    lines.append("<!-- END:CANONICAL_7HOST_TABLE -->")
    return "\n".join(lines)


# Both explorers sign 64 B. Only the main explorer varies the verification workload.
DESKTOP_VIEWS = {
    "m6_64": ("apple-m6", "64 B"),
    "m6_1m": ("apple-m6", "1 MiB"),
    "zen5_64": ("x86-9700x", "64 B"),
    "m4_64": ("apple-m4", "64 B"),
}
MATCHED_RESULTS = "2026-12-10-blincs-128"


def desktop_times(metrics: dict, cid: str, *, matched: bool = False) -> dict:
    views = {}
    for key, (host, size) in DESKTOP_VIEWS.items():
        if matched and size != "64 B":
            continue
        m = metrics["hosts"][host]["contenders"][cid]
        times = {"sign": m["sign"]["64 B"], "verify": m["verify"][size]}
        if matched:
            times["keygen"] = m["keygen"]["seed"]
        if not all(math.isfinite(v) and v > 0 for v in times.values()):
            raise ValueError(f"invalid Pareto timing: {cid} on {host} ({size})")
        views[key] = {**times, "approx": False}
    return views


def classical_rows(metrics: dict, *, matched: bool = False) -> list[dict]:
    """Use the dashboard's selected implementations and wire sizes, not the fastest row per cell."""
    return [
        {
            "id": cid,
            "name": info["name"],
            "short": info["short"].removeprefix("ECDSA "),
            "cls": info["family"],
            "assumption": info["assumption"],
            "sig": info["sig_bytes"],
            "pk": info["pk_bytes"],
            "m": desktop_times(metrics, cid, matched=matched),
        }
        for cid, info in CONTENDER_INFO.items() if info["family"] == "prequantum"
    ]


def patch_pareto_html(html: str, metrics: dict, *, include_classical: bool = True) -> str:
    """Update the embedded JSON `const SCHEMES = [...];` numbers and dataset tag in pareto-3way.html."""
    pat = re.compile(r"(const SCHEMES = )(\[.*?\n\])(;)", re.DOTALL)
    m = pat.search(html)
    if not m:
        raise ValueError("pareto-3way.html missing `const SCHEMES = [...];` block")
    schemes = [s for s in json.loads(m.group(2)) if s.get("cls") != "prequantum"]
    for item in schemes:
        cid = PARETO_ID_TO_CONTENDER.get(item["id"])
        if cid:
            item["m"].update(desktop_times(metrics, cid))  # Keep the separate Cortex-M models.
    if include_classical:
        schemes.extend(classical_rows(metrics))
    dumped = json.dumps(schemes, indent=2)
    out = html[: m.start(2)] + dumped + html[m.end(2) :]
    dataset = Path(metrics["results_dir"]).name
    out = re.sub(r"2026-\d{2}-\d{2}-blincs-128(?:-[a-z0-9]+)?", dataset, out)
    return out


def patch_matched_html(html: str, results: Path) -> str:
    """Keep the matched-primitive explorer on the same run as its calibrated models."""
    block = re.search(r"const CLASSICAL = (\[.*?\n  \]);", html, re.DOTALL)
    if not block:
        raise ValueError("matched explorer missing CLASSICAL block")
    # This frozen dataset need not cover hosts added to the dashboard in later runs.
    raw = results / MATCHED_RESULTS / "raw"
    hosts = {host: {"contenders": parse_host_tsv(raw / f"{host}.tsv")[0]}
             for host, size in DESKTOP_VIEWS.values() if size == "64 B"}
    rows = classical_rows({"hosts": hosts}, matched=True)
    text = json.dumps(rows, indent=2).replace("\n", "\n  ")
    return html[:block.start(1)] + text + html[block.end(1):]


def fmt_us_cell(us: float) -> str:
    """Format a microsecond cell for blincs-paper's all-us table."""
    if us >= 1000.0:
        # Round to 3 significant figures cleanly (1,630 / 11,000 / 246,000)
        ms_lbl = fmt_time_us(us, compact=True)
        rounded = int(round(us, -1 if us < 10000 else (-2 if us < 100000 else -3)))
        return f'<td class="num" title="{ms_lbl}">{rounded:,}</td>'
    if us < 20.0:
        whole, frac = f"{us:.1f}".split(".")
        return f'<td class="num">{whole}<span class="dec">.{frac}</span></td>'
    return f'<td class="num">{round(us):,}</td>'


def patch_blincs_paper_index(html: str, metrics: dict) -> str:
    """Deterministically sync Apple M6 BLINCS + contender numbers into blincs-paper/docs/index.html."""
    m6 = metrics["hosts"]["apple-m6"]["contenders"]
    bl = m6["blincs_128"]
    s64_s = fmt_time_us(bl["sign"]["64 B"], compact=True)
    v64_s = fmt_time_us(bl["verify"]["64 B"], compact=True)
    v1m_s = fmt_time_us(bl["verify"]["1 MiB"], compact=True)
    s64_td = fmt_us_cell(bl["sign"]["64 B"])
    v64_td = fmt_us_cell(bl["verify"]["64 B"])
    v1m_td = fmt_us_cell(bl["verify"]["1 MiB"])

    # 1. Update prose callout
    html = re.sub(
        r"(<strong>BLINCS</strong> \(<strong>)[^<]+(</strong> sign, <strong>)[^<]+(</strong> verify)",
        rf"\g<1>{s64_s}\g<2>{v64_s}\g<3>",
        html,
        count=1,
    )
    html = re.sub(
        r"(on 1&nbsp;MiB payloads, BLINCS verifies in <strong>)[^<]+(</strong>)",
        rf"\g<1>{v1m_s}\g<2>",
        html,
        count=1,
    )
    # 2. Update BLINCS row in the compact all-µs table
    html = re.sub(
        r'(<tr class="hl" data-scheme="blincs">.*?<td class="num">48 B</td>)(?:<td\b[^>]*>.*?</td>){3}(</tr>)',
        rf"\g<1>{s64_td}{v64_td}{v1m_td}\g<2>",
        html,
        count=1,
    )
    # 3. Update dataset tag in blincs-paper/docs/index.html
    dataset = Path(metrics["results_dir"]).name
    html = re.sub(r"2026-\d{2}-\d{2}-blincs-128(?:-[a-z0-9]+)?", dataset, html)
    # 4. Update var SCHEMES JSON entry for blincs (exact 3-decimal medians)
    m_var = re.search(r"(var SCHEMES = )(\[.*?\])(;)", html)
    if m_var:
        arr = json.loads(m_var.group(2))
        for item in arr:
            cid = PARETO_ID_TO_CONTENDER.get(item.get("id", ""))
            if cid and cid in m6:
                item["s64"] = m6[cid]["sign"]["64 B"]
                item["v64"] = m6[cid]["verify"]["64 B"]
                item["s1m"] = m6[cid]["sign"]["1 MiB"]
                item["v1m"] = m6[cid]["verify"]["1 MiB"]
        new_json = json.dumps(arr, ensure_ascii=True)
        html = html[:m_var.start(2)] + new_json + html[m_var.end(2):]
    return html


def patch_readme(readme: str, table: str) -> str:
    marker_re = re.compile(r"<!-- BEGIN:CANONICAL_7HOST_TABLE.*?<!-- END:CANONICAL_7HOST_TABLE -->", re.DOTALL)
    if marker_re.search(readme):
        return marker_re.sub(table, readme, count=1)
    # First-time migration: replace the hand-written `### Hash-only signatures head-to-head` table
    sec_re = re.compile(
        r"(### Hash-only signatures head-to-head \(64 B & 1 MiB\)\n\n)\| Machine \| Scheme \|.*?(?=\n### |\n## |\Z)",
        re.DOTALL,
    )
    if sec_re.search(readme):
        return sec_re.sub(rf"\g<1>{table}\n", readme, count=1)
    return readme


def run_self_test() -> int:
    sample_metrics = {
        "results_dir": "2026-12-11-test",
        "hosts": {
            h: {
                "label": lbl,
                "arch": arch,
                "contenders": {
                    "blincs_128": {
                        "keygen": {"seed": 31760.0},
                        "sign": {"64 B": 1620.0, "1 MiB": 1900.0},
                        "verify": {"64 B": 7.35, "1 MiB": 147.0},
                    }
                },
            }
            for h, lbl, arch in HOSTS
        },
    }
    pareto_in = (
        'const SCHEMES = [\n'
        '{\n  "id": "blincs",\n  "m": {\n'
        '    "m6_64": { "sign": 9999.0, "verify": 99.0, "approx": false },\n'
        '    "m6_1m": { "sign": 9999.0, "verify": 999.0, "approx": false },\n'
        '    "zen5_64": { "sign": 9999.0, "verify": 99.0, "approx": false },\n'
        '    "m4_64": { "sign": 9999.0, "verify": 99.0, "approx": false }\n'
        '  }\n}\n];\n<!-- dataset 2026-12-10-blincs-128 -->'
    )
    for host in sample_metrics["hosts"].values():
        for cid, info in CONTENDER_INFO.items():
            if info["family"] == "prequantum":
                host["contenders"][cid] = {
                    "keygen": {"seed": 6.0},
                    "sign": {"64 B": 3.0, "1 MiB": 700.0},
                    "verify": {"64 B": 14.0, "1 MiB": 450.0},
                }
    pareto_out = patch_pareto_html(pareto_in, sample_metrics)
    assert patch_pareto_html(pareto_out, sample_metrics) == pareto_out
    assert '"ed25519_vg"' in pareto_out and '"verify": 450.0' in pareto_out and '"sign": 700.0' not in pareto_out
    check = sample_metrics["hosts"]["apple-m4"]["contenders"]["ed25519_vg"]["verify"]
    check["64 B"] = 0.0
    try:
        patch_pareto_html(pareto_in, sample_metrics)
        raise AssertionError("zero verification time is invalid on a log axis")
    except ValueError as exc:
        assert "ed25519_vg on apple-m4" in str(exc)
    finally:
        check["64 B"] = 14.0
    assert '"sign": 1620.0' in pareto_out and '"verify": 7.35' in pareto_out, pareto_out
    assert "2026-12-11-test" in pareto_out, pareto_out
    assert pareto_out != pareto_in
    try:
        patch_pareto_html("<html>no schemes block</html>", sample_metrics)
        raise AssertionError("planted fault: missing SCHEMES block was not rejected")
    except ValueError:
        pass

    paper_in = (
        '<strong>BLINCS</strong> (<strong>1.73 ms</strong> sign, <strong>10.3 µs</strong> verify) '
        'on 1&nbsp;MiB payloads, BLINCS verifies in <strong>148 µs</strong>\n'
        '<tr class="hl" data-scheme="blincs"><td class="num">48 B</td><td class="num">1.73 ms</td><td class="num">10.3 µs</td><td class="num">148 µs</td></tr>\n'
        'var SCHEMES = [{"id": "blincs", "s64": 1730.0, "v64": 10.25, "s1m": 2007.0, "v1m": 148.0}];'
    )
    paper_out = patch_blincs_paper_index(paper_in, sample_metrics)
    assert "<strong>1.62 ms</strong> sign, <strong>7.35 µs</strong> verify" in paper_out, paper_out
    assert '<td class="num" title="1.62 ms">1,620</td><td class="num">7<span class="dec">.3</span></td><td class="num">147</td>' in paper_out, paper_out
    assert '"v64": 7.35' in paper_out, paper_out

    table = render_readme_table(sample_metrics)
    assert "<!-- BEGIN:CANONICAL_7HOST_TABLE" in table and "**7.35 µs**" in table
    print("sync_perf_views.py --self-test: PASS (pareto + blincs-paper + README table sync & drift detection verified)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Emit canonical metrics.json and sync/check downstream perf views.")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--results", type=Path, help="Path to results/<run> directory containing raw/*.tsv")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--blincs-paper", type=Path, help="Optional path to blincs-paper checkout to sync/check docs/index.html")
    ap.add_argument("--check", action="store_true", help="Fail closed (exit 1) if any downstream file drifts from canonical metrics")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.results:
        ap.error("--results is required")

    metrics = build_metrics(args.results)
    metrics_path = args.repo / "docs/metrics.json"
    metrics_text = json.dumps(metrics, indent=2) + "\n"

    drifted: list[str] = []

    def apply_or_check(path: Path, new_text: str, ignore_generated_ts: bool = False) -> None:
        old_text = path.read_text(encoding="utf-8") if path.exists() else ""
        if ignore_generated_ts:
            cmp_old = re.sub(r'"generated_utc":\s*"[^"]+"', '"generated_utc": ""', old_text)
            cmp_new = re.sub(r'"generated_utc":\s*"[^"]+"', '"generated_utc": ""', new_text)
        else:
            cmp_old, cmp_new = old_text, new_text
        if cmp_old != cmp_new:
            if args.check:
                drifted.append(str(path))
            else:
                path.write_text(new_text, encoding="utf-8")
                print(f"SYNCED {path}")

    apply_or_check(metrics_path, metrics_text, ignore_generated_ts=True)

    for rel in ("docs/pareto-3way.html", "docs/preview-pareto-3way.html"):
        p = args.repo / rel
        if p.exists():
            include_classical = p.name == "pareto-3way.html"  # The legacy PQ preview has no classical controls.
            apply_or_check(p, patch_pareto_html(p.read_text(encoding="utf-8"), metrics, include_classical=include_classical))

    matched = args.repo / "docs/slincs-matched-pareto-3way.html"
    if matched.exists():
        apply_or_check(matched, patch_matched_html(matched.read_text(encoding="utf-8"), args.repo / "results"))

    readme_p = args.repo / "README.md"
    if readme_p.exists():
        apply_or_check(readme_p, patch_readme(readme_p.read_text(encoding="utf-8"), render_readme_table(metrics)))

    if args.blincs_paper:
        idx = args.blincs_paper / "docs/index.html"
        if idx.exists():
            apply_or_check(idx, patch_blincs_paper_index(idx.read_text(encoding="utf-8"), metrics))

    if drifted:
        print("FAIL: stale performance views detected (run sync_perf_views.py without --check):", file=sys.stderr)
        for d in drifted:
            print(f"  - {d}", file=sys.stderr)
        return 1
    print("PASS: all performance views match canonical metrics" if args.check else "DONE: canonical metrics.json & views synced")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
