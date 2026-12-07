"""
Render the architecture and detection lifecycle diagrams with Graphviz.
Usage: python scripts/diagrams.py   (needs the `dot` binary from Graphviz)
"""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMG = ROOT / "images"

BG = "#0d1117"
FONT = "Helvetica"

ARCH = f"""
digraph G {{
  graph [bgcolor="{BG}", rankdir=LR, pad=0.4, nodesep=0.45, ranksep=0.9, fontname="{FONT}", fontcolor="white",
         label="Detection Engineering Lab Architecture", labelloc=t, fontsize=22];
  node  [shape=box, style="rounded,filled", fontname="{FONT}", fontsize=12, fontcolor="white", color="#30363d", penwidth=1.4];
  edge  [color="#8b949e", fontname="{FONT}", fontsize=10, fontcolor="#c9d1d9", penwidth=1.3];

  subgraph cluster_emul {{
    label="Adversary emulation"; fontsize=14; color="#f85149"; style="rounded,dashed"; fontcolor="#ff7b72";
    atomic  [label="Atomic Red Team\\n(Windows techniques)", fillcolor="#8e1519"];
    stratus [label="Stratus Red Team\\n(AWS techniques)", fillcolor="#8e1519"];
  }}

  subgraph cluster_win {{
    label="Windows lab (VirtualBox / Hyper-V)"; fontsize=14; color="#3b82f6"; style="rounded"; fontcolor="#79c0ff";
    dc     [label="DC01\\nWindows Server\\nAD DS + Security log", fillcolor="#1d4ed8"];
    client [label="CLIENT01\\nWindows 11\\nSysmon (SwiftOnSecurity config)", fillcolor="#1d4ed8"];
  }}

  subgraph cluster_aws {{
    label="AWS lab account"; fontsize=14; color="#f59e0b"; style="rounded"; fontcolor="#f2cc60";
    ct  [label="CloudTrail\\n(all regions, management events)", fillcolor="#b45309"];
    s3  [label="S3 log bucket", fillcolor="#b45309"];
  }}

  subgraph cluster_siem {{
    label="SIEM"; fontsize=14; color="#3fb950"; style="rounded"; fontcolor="#7ee787";
    fwd   [label="Splunk Universal Forwarder\\n/ Winlogbeat", fillcolor="#196c2e"];
    siem  [label="Splunk Free\\nor Elastic Security", fillcolor="#196c2e"];
    alert [label="Saved searches /\\ndetection rules", fillcolor="#196c2e"];
  }}

  subgraph cluster_code {{
    label="Detection as code (GitHub)"; fontsize=14; color="#a371f7"; style="rounded"; fontcolor="#d2a8ff";
    sigma [label="Sigma rules\\nmapped to ATT&CK", fillcolor="#6e40c9"];
    ci    [label="GitHub Actions\\nlint + convert + coverage", fillcolor="#6e40c9"];
    nav   [label="ATT&CK Navigator layer\\n+ coverage heatmap", fillcolor="#6e40c9"];
  }}

  analyst [label="SOC analyst\\ntriage runbooks", shape=box, fillcolor="#30363d"];

  atomic  -> client [label="emulate"];
  atomic  -> dc;
  stratus -> ct     [label="emulate"];
  client  -> fwd    [label="Sysmon events"];
  dc      -> fwd    [label="Security events"];
  ct      -> s3;
  s3      -> siem   [label="CloudTrail JSON"];
  fwd     -> siem;
  sigma   -> ci;
  ci      -> alert  [label="SPL / Lucene"];
  ci      -> nav;
  siem    -> alert;
  alert   -> analyst [label="alert"];
  analyst -> sigma  [label="tuning feedback", style=dashed, color="#d2a8ff", constraint=false];
}}
"""

LIFECYCLE = f"""
digraph L {{
  graph [bgcolor="{BG}", rankdir=LR, pad=0.4, nodesep=0.35, ranksep=0.45, fontname="{FONT}", fontcolor="white",
         label="Detection lifecycle used for every rule", labelloc=t, fontsize=20];
  node  [shape=box, style="rounded,filled", fontname="{FONT}", fontsize=12, fontcolor="white", color="#30363d",
         fillcolor="#21262d", width=1.6, height=0.9];
  edge  [color="#8b949e", penwidth=1.4];

  r [label="1. Research\\nATT&CK technique\\n+ data source", fillcolor="#1f6feb"];
  w [label="2. Write\\nSigma rule", fillcolor="#6e40c9"];
  v [label="3. Validate\\nCI lint +\\nconversion", fillcolor="#6e40c9"];
  d [label="4. Deploy\\nSPL / Lucene\\nto SIEM", fillcolor="#196c2e"];
  e [label="5. Emulate\\nAtomic / Stratus\\nRed Team", fillcolor="#8e1519"];
  c [label="6. Confirm\\nalert fired\\n(screenshot)", fillcolor="#196c2e"];
  t [label="7. Tune\\nfalse positives", fillcolor="#9e6a03"];
  m [label="8. Map + document\\nNavigator layer,\\nrunbook", fillcolor="#1f6feb"];

  r -> w -> v -> d -> e -> c -> t -> m;
  m -> r [label="  next technique", fontcolor="#c9d1d9", fontname="{FONT}", fontsize=10, style=dashed, constraint=false];
}}
"""


def render(src, name):
    out = IMG / f"{name}.png"
    subprocess.run(["dot", "-Tpng", "-Gdpi=150", "-o", str(out)], input=src, text=True, check=True)
    print(f"wrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    IMG.mkdir(exist_ok=True)
    render(ARCH, "architecture")
    render(LIFECYCLE, "detection-lifecycle")
