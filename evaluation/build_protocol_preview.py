#!/usr/bin/env python3
"""Recompute the local two-construction preview from archived native receipts."""
import json
from pathlib import Path
from kemkit import contract as c,report as rendering
from protocolkit import model,report

HERE=Path(__file__).resolve().parent
bundles=[report.bundle(model.load(HERE/"examples"/name),c.strict_json(HERE/"evidence"/f"protocol-{name}-apple-m5-v1.json",128*1024*1024),c.strict_json(HERE/"evidence"/f"kit-{name}-apple-m5-v1.json",128*1024*1024)) for name in ("mlkem","dhkem")]
data={"format":"crucible-evaluation-bundle-draft-1","status":"Local executable-protocol preview; no certification or production admission","schemes":[s for b in bundles for s in b["schemes"]]}
for scheme in data["schemes"]:
    scheme["group"]="published"
    scheme["declaration_label"]="Published construction · local implementation evidence"
(HERE/"protocol-observations.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
(HERE/"protocol-preview.html").write_text(rendering.render(data))
print("Recomputed",len(data["schemes"]),"schemes and",sum(len(s["observations"]) for s in data["schemes"]),"observations")
