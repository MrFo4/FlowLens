"""Apply the first run's knowledge base to an independent capture, without refitting."""
import json
from pathlib import Path
import subprocess
import sys
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score

base=Path(sys.argv[1] if len(sys.argv)>1 else "/data")
folder=base/"repeat"
raw=pd.read_csv(folder/"flows.csv")
plan=pd.read_csv(folder/"manifest.csv")
audit=json.loads((folder/"capture.json").read_text())
ref=pd.read_csv(base/"evidence"/"manifest.csv")
if not (len(raw)==len(plan)==audit["sessions"]==3000 and ref.equals(plan)
        and audit["socket_drops"]==audit["unassigned"]==0 and raw.src_port.is_unique
        and (raw.end_reason=="fin").all()
        and (raw.pkts_up+raw.pkts_down).sum()==audit["matched_packets"]):
    raise ValueError("Check capture, schedule and socket counters")
d=plan.merge(raw,on=["src_port","dst_port"],validate="one_to_one")
if len(d)!=3000 or not ((d.request_B==d.data_up)&(d.reply_B==d.data_down)).all():
    raise ValueError("Frame mismatch")
subprocess.run(["/lab/infer","score",str(folder),str(base/"evidence")],check=True)
z=pd.read_csv(folder/"journal.tsv",sep="\t")
d=d.merge(z[["src_port","ml","rules","alarm"]],on="src_port",validate="one_to_one")
if len(d)!=3000:
    raise ValueError("Missing decisions")
d["label"]=(d.scenario!="normal").astype(int)
normal=d[d.label==0]
record={"capture":audit, "median_normal_ms":float(normal.duration_ms.median())}
for name,group in [("known",d[d.scenario!="spare"]),("spare",d[d.scenario=="spare"])]:
    record[name]={}
    for predictor in ["ml","rules","alarm"]:
        yy,pp=group.label,group[predictor]
        record[name][predictor]={"matrix":confusion_matrix(yy,pp,labels=[0,1]).tolist(),
                                 "f1":float(f1_score(yy,pp,zero_division=0))}
text=json.dumps(record,indent=2)
(folder/"frozen.json").write_text(text+"\n",encoding="utf-8")
print(text)
