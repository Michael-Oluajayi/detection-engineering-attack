"""
Build everything from scripts/catalog.py:

  rules/**.yml                      Sigma rules
  queries/splunk/*.spl              Splunk SPL (converted with pySigma)
  queries/elastic/*.lucene          Elastic Lucene (converted with pySigma)
  navigator/coverage-layer.json     MITRE ATT&CK Navigator layer
  images/attack-coverage-heatmap.png
  images/detections-by-tactic.png
  docs/RUNBOOKS.md, tests/TEST-PLAN.md
  README.md detection table (between the DETECTIONS markers)

Usage:  python scripts/build.py            (needs: pip install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch matplotlib pyyaml)
        python scripts/build.py --no-convert   (skip query conversion)
"""

import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from catalog import AUTHOR, DATE, DETECTIONS, TACTICS  # noqa: E402

TACTIC_NAME = dict(TACTICS)
LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ----------------------------------------------------------------------------- sigma
def sigma_rule(d):
    tags = [f"attack.{t}" for t in d["tactics"]] + [f"attack.{d['technique'].lower()}"]
    rule = {
        "title": d["title"],
        "id": d["uuid"],
        "status": "test",
        "description": d["description"],
        "references": [f"https://attack.mitre.org/techniques/{d['technique'].replace('.', '/')}/"],
        "author": AUTHOR,
        "date": DATE,
        "tags": tags,
        "logsource": d["logsource"],
        "detection": d["detection"],
        "falsepositives": d["falsepositives"],
        "level": d["level"],
    }
    return rule


def rule_path(d):
    return ROOT / "rules" / d["platform"] / f"{d['file']}.yml"


def write_rules():
    for d in DETECTIONS:
        p = rule_path(d)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", newline="\n") as f:
            f.write(f"# {d['key']}  |  {d['technique']} {d['technique_name']}\n")
            yaml.safe_dump(sigma_rule(d), f, sort_keys=False, allow_unicode=True, width=120)
    print(f"wrote {len(DETECTIONS)} Sigma rules")


# ----------------------------------------------------------------------------- convert
def convert(d, target, pipeline, outdir, ext):
    cmd = ["sigma", "convert", "-t", target]
    cmd += ["-p", pipeline] if pipeline else ["--without-pipeline"]
    cmd += [str(rule_path(d))]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"conversion failed for {d['file']} ({target}):\n{r.stderr}")
    q = r.stdout.strip()
    out = ROOT / "queries" / outdir / f"{d['key']}_{d['file']}.{ext}"
    out.write_text(f"{q}\n", newline="\n")
    return q


def convert_all():
    results = {}
    for d in DETECTIONS:
        win = d["platform"] == "windows"
        spl = convert(d, "splunk", "splunk_windows" if win else None, "splunk", "spl")
        luc = convert(d, "lucene", "ecs_windows" if win else None, "elastic", "lucene")
        results[d["key"]] = (spl, luc)
    print(f"converted {len(results)} rules to Splunk SPL and Elastic Lucene")
    return results


# ----------------------------------------------------------------------------- navigator
def navigator_layer():
    entries = defaultdict(lambda: {"score": 0, "names": []})
    for d in DETECTIONS:
        for t in d["tactics"]:
            e = entries[(d["technique"], t)]
            e["score"] += 1
            e["names"].append(f"{d['key']} {d['title']}")
    techniques = [
        {
            "techniqueID": tid,
            "tactic": tac,
            "score": e["score"],
            "color": "",
            "comment": "; ".join(e["names"]),
            "enabled": True,
            "showSubtechniques": True,
        }
        for (tid, tac), e in sorted(entries.items())
    ]
    layer = {
        "name": "Detection Coverage - Michael Olu-Ajayi",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"{len(DETECTIONS)} Sigma detections across Windows endpoints and AWS CloudTrail.",
        "filters": {"platforms": ["Windows", "IaaS", "Identity Provider"]},
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#d6e9ff", "#4f9cff", "#0b3d91"], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": "1 detection", "color": "#8fc1ff"},
            {"label": "2+ detections", "color": "#0b3d91"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#1f2937",
    }
    out = ROOT / "navigator" / "coverage-layer.json"
    out.write_text(json.dumps(layer, indent=2) + "\n", newline="\n")
    print(f"wrote Navigator layer with {len(techniques)} technique/tactic cells")


# ----------------------------------------------------------------------------- images
def heatmap():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch

    by_tactic = defaultdict(dict)
    for d in DETECTIONS:
        for t in d["tactics"]:
            cell = by_tactic[t].setdefault(d["technique"], {"name": d["technique_name"], "dets": []})
            cell["dets"].append(d)

    cols = [t for t, _ in TACTICS]
    max_rows = max(len(v) for v in by_tactic.values())
    cw, ch, gap = 2.3, 1.05, 0.12
    fig_w = len(cols) * (cw + gap) + 0.6
    fig_h = (max_rows + 2.4) * (ch + gap) + 0.8
    fig, ax = plt.subplots(figsize=(fig_w, fig_h), dpi=150)
    bg = "#0d1117"
    fig.patch.set_facecolor(bg)
    ax.set_facecolor(bg)
    ax.set_xlim(0, fig_w)
    ax.set_ylim(0, fig_h)
    ax.axis("off")

    ax.text(0.3, fig_h - 0.45, "MITRE ATT&CK Detection Coverage", color="white", fontsize=20, weight="bold", va="center")
    n_tech = len({d["technique"] for d in DETECTIONS})
    n_tac = len(by_tactic)
    ax.text(0.3, fig_h - 0.95,
            f"{len(DETECTIONS)} Sigma detections  |  {n_tech} techniques  |  {n_tac} of {len(TACTICS)} tactics  |  Windows endpoints + AWS CloudTrail",
            color="#9da7b3", fontsize=11, va="center")

    def color_for(dets):
        plats = {x["platform"] for x in dets}
        n = len(dets)
        if plats == {"aws"}:
            return "#f59e0b" if n == 1 else "#b45309"
        if plats == {"windows"}:
            return "#3b82f6" if n == 1 else "#1d4ed8"
        return "#8b5cf6"

    top = fig_h - 1.5
    for i, tac in enumerate(cols):
        x = 0.3 + i * (cw + gap)
        cells = by_tactic.get(tac, {})
        hdr = FancyBboxPatch((x, top - ch * 0.8), cw, ch * 0.8, boxstyle="round,pad=0.02,rounding_size=0.08",
                             fc="#21262d", ec="#30363d")
        ax.add_patch(hdr)
        ax.text(x + cw / 2, top - ch * 0.4, TACTIC_NAME[tac], color="white", fontsize=9.5, weight="bold",
                ha="center", va="center", wrap=True)
        ax.text(x + cw / 2, top - ch * 0.8 - 0.15, f"{len(cells)} technique{'s' if len(cells) != 1 else ''}",
                color="#9da7b3", fontsize=8, ha="center", va="center")
        y = top - ch * 0.8 - 0.35
        if not cells:
            box = FancyBboxPatch((x, y - ch), cw, ch, boxstyle="round,pad=0.02,rounding_size=0.08",
                                 fc="#161b22", ec="#30363d", ls="--")
            ax.add_patch(box)
            ax.text(x + cw / 2, y - ch / 2, "Gap\n(roadmap)", color="#6e7681", fontsize=8.5, ha="center", va="center")
        for tid, cell in sorted(cells.items()):
            box = FancyBboxPatch((x, y - ch), cw, ch, boxstyle="round,pad=0.02,rounding_size=0.08",
                                 fc=color_for(cell["dets"]), ec="#0d1117")
            ax.add_patch(box)
            name = cell["name"].split(": ")[-1]
            if len(name) > 26:
                name = name[:25] + "…"
            ax.text(x + 0.1, y - 0.22, tid, color="white", fontsize=9, weight="bold", va="center")
            ax.text(x + cw - 0.1, y - 0.22, f"{len(cell['dets'])}", color="white", fontsize=9, weight="bold",
                    ha="right", va="center")
            ax.text(x + 0.1, y - 0.55, name, color="white", fontsize=7.6, va="center")
            keys = ", ".join(dd["key"].replace("DET-", "#") for dd in cell["dets"])
            ax.text(x + 0.1, y - 0.83, keys, color="#e6edf3", fontsize=7, va="center", alpha=0.85)
            y -= ch + gap

    # legend
    ly = 0.35
    items = [("#3b82f6", "Windows (Sysmon / Security log)"), ("#f59e0b", "AWS (CloudTrail)"),
             ("#8b5cf6", "Both platforms"), ("#161b22", "Gap on roadmap")]
    lx = 0.3
    for c, label in items:
        ax.add_patch(FancyBboxPatch((lx, ly - 0.12), 0.3, 0.24, boxstyle="round,pad=0.01", fc=c, ec="#30363d"))
        ax.text(lx + 0.4, ly, label, color="#c9d1d9", fontsize=9, va="center")
        lx += 3.2
    ax.text(fig_w - 0.3, ly, "Number in each box = detections mapped  |  #NNN = detection ID",
            color="#6e7681", fontsize=8.5, ha="right", va="center")

    out = ROOT / "images" / "attack-coverage-heatmap.png"
    fig.savefig(out, facecolor=bg, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {out.relative_to(ROOT)}")


def tactic_bars():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    win = Counter()
    aws = Counter()
    for d in DETECTIONS:
        for t in d["tactics"]:
            (win if d["platform"] == "windows" else aws)[t] += 1
    labels = [n for _, n in TACTICS]
    keys = [k for k, _ in TACTICS]
    w = [win[k] for k in keys]
    a = [aws[k] for k in keys]

    bg = "#0d1117"
    fig, ax = plt.subplots(figsize=(11, 5.2), dpi=150)
    fig.patch.set_facecolor(bg)
    ax.set_facecolor(bg)
    y = range(len(labels))[::-1]
    ax.barh(list(y), w, color="#3b82f6", label="Windows")
    ax.barh(list(y), a, left=w, color="#f59e0b", label="AWS")
    for yi, wi, ai in zip(y, w, a):
        if wi + ai:
            ax.text(wi + ai + 0.1, yi, str(wi + ai), color="white", va="center", fontsize=10, weight="bold")
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels, color="#c9d1d9", fontsize=10)
    ax.tick_params(axis="x", colors="#6e7681")
    for s in ax.spines.values():
        s.set_visible(False)
    ax.xaxis.grid(True, color="#21262d")
    ax.set_axisbelow(True)
    ax.set_title("Detections per ATT&CK tactic", color="white", fontsize=15, weight="bold", loc="left", pad=14)
    leg = ax.legend(frameon=False, loc="lower right", fontsize=10)
    for t in leg.get_texts():
        t.set_color("#c9d1d9")

    sev = Counter(d["level"] for d in DETECTIONS)
    sev_txt = "   ".join(f"{k.title()}: {sev.get(k, 0)}" for k in ["critical", "high", "medium", "low"])
    fig.text(0.01, 0.01, f"Severity mix   {sev_txt}", color="#9da7b3", fontsize=10)

    out = ROOT / "images" / "detections-by-tactic.png"
    fig.savefig(out, facecolor=bg, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {out.relative_to(ROOT)}")


# ----------------------------------------------------------------------------- docs
def md_escape(s):
    return s.replace("|", "\\|")


def readme_table():
    rows = ["| ID | Detection | ATT&CK | Tactic | Data source | Severity | Rule |",
            "|---|---|---|---|---|---|---|"]
    for d in sorted(DETECTIONS, key=lambda x: x["key"]):
        tech = f"[{d['technique']}](https://attack.mitre.org/techniques/{d['technique'].replace('.', '/')}/)"
        tac = ", ".join(TACTIC_NAME[t] for t in d["tactics"])
        rel = rule_path(d).relative_to(ROOT).as_posix()
        rows.append(f"| {d['key']} | {md_escape(d['title'])} | {tech} | {tac} | {md_escape(d['data_source'])} | "
                    f"{d['level'].title()} | [yml]({rel}) |")
    return "\n".join(rows)


def inject_readme():
    p = ROOT / "README.md"
    s = p.read_text()
    start, end = "<!-- DETECTIONS:START -->", "<!-- DETECTIONS:END -->"
    a, b = s.index(start) + len(start), s.index(end)
    s = s[:a] + "\n" + readme_table() + "\n" + s[b:]
    p.write_text(s, newline="\n")
    print("updated README detection table")


def test_plan():
    lines = ["# Test Plan", "",
             "Every detection is proven by emulating the technique in the lab and confirming the alert fires.",
             "Run each test, fill in **Result**, **Alert time**, and **Notes**, and save the screenshot to `screenshots/` with the listed name.",
             "", "> Run these only in your own isolated lab VMs and your own lab AWS account.", "",
             "| ID | Technique | Emulation source | Command / action | Expected alert | Screenshot | Result | Alert time | Notes |",
             "|---|---|---|---|---|---|---|---|---|"]
    for d in DETECTIONS:
        lines.append(f"| {d['key']} | {d['technique']} | {md_escape(d['atomic'])} | `{md_escape(d['simulate'])}` | "
                     f"{md_escape(d['title'])} | `{d['key'].lower()}-alert.png` | ☐ Pass ☐ Fail | | |")
    lines += ["", "## Tuning log", "",
              "Record every false positive you see and what you changed.", "",
              "| Date | ID | False positive seen | Change made | Rule version |", "|---|---|---|---|---|", "| | | | | |", ""]
    (ROOT / "tests" / "TEST-PLAN.md").write_text("\n".join(lines), newline="\n")
    print("wrote tests/TEST-PLAN.md")


def runbooks():
    lines = ["# Triage Runbooks", "",
             "What a SOC analyst does when each detection fires. Ordered by severity.", ""]
    for d in sorted(DETECTIONS, key=lambda x: (LEVEL_ORDER[x["level"]], x["key"])):
        lines += [f"## {d['key']}: {d['title']}",
                  "",
                  f"- **Severity:** {d['level'].title()}",
                  f"- **ATT&CK:** [{d['technique']} {d['technique_name']}](https://attack.mitre.org/techniques/{d['technique'].replace('.', '/')}/)",
                  f"- **Data source:** {d['data_source']}",
                  f"- **What it means:** {d['description']}",
                  f"- **Common false positives:** {'; '.join(d['falsepositives'])}",
                  f"- **Triage steps:** {d['triage']}",
                  f"- **Rule:** [`{rule_path(d).relative_to(ROOT).as_posix()}`](../{rule_path(d).relative_to(ROOT).as_posix()})",
                  ""]
    (ROOT / "docs" / "RUNBOOKS.md").write_text("\n".join(lines), newline="\n")
    print("wrote docs/RUNBOOKS.md")


if __name__ == "__main__":
    write_rules()
    if "--no-convert" not in sys.argv:
        convert_all()
    navigator_layer()
    heatmap()
    tactic_bars()
    test_plan()
    runbooks()
    if (ROOT / "README.md").exists():
        inject_readme()
