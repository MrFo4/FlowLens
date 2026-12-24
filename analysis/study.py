"""Offline training and audit. Only observed header features are available to infer."""
from pathlib import Path
import json
import platform
import subprocess
import sys
import numpy as np
import pandas as pd
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.metrics import (confusion_matrix, accuracy_score, precision_score,
                             recall_score, f1_score)

D = Path(sys.argv[1] if len(sys.argv) > 1 else "/data")
def save(name, value):
    (D / name).write_text(json.dumps(value, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")

def require(cond, msg):
    if not cond:
        raise ValueError(msg)

a = pd.read_csv(D / "flows.csv")
b = pd.read_csv(D / "manifest.csv")
audit = json.loads((D / "capture.json").read_text())
require(len(a) == len(b) == audit["sessions"] == 3000, "Session count mismatch")
require(audit["socket_drops"] == 0 and audit["unassigned"] == 0, "Incomplete capture")
require(audit["matched_packets"] == (a.pkts_up+a.pkts_down).sum(), "Packet count mismatch")
require(not a.isna().any().any() and not b.isna().any().any(), "Missing values")
require(a.src_port.is_unique and b.src_port.is_unique, "Source port reused")
df = b.merge(a, on=["src_port", "dst_port"], how="inner", validate="one_to_one")
require(len(df)==len(a) and df.session_id.is_unique, "Manifest mismatch")
require((df.request_B==df.data_up).all() and (df.reply_B==df.data_down).all(),
        "Payload counters differ from service log")
require((df.proto=="TCP").all() and (df.end_reason=="fin").all(), "Incomplete TCP session")
require(((df.flags_up & 19)==19).all() and ((df.flags_down & 19)==19).all(), "Flags incomplete")
require((df.ip_up>=df.data_up+40*df.pkts_up).all() and
        (df.ip_down>=df.data_down+40*df.pkts_down).all(), "Impossible IPv4 lengths")
require((df.duration_ms>=df.iat_max_ms).all() and (df.iat_mean_ms>=0).all(), "Timing error")
require((df.session_id==np.arange(1,3001)).all(), "Unexpected order")
require(df.start_ns.is_monotonic_increasing, "Clock moved backwards")
# Recompute the trailing-window feature independently, excluding the current SYN.
ts=df.start_ns.to_numpy()
counts=np.arange(len(ts))-np.searchsorted(ts,ts-50_000_000,side="right")
require(np.array_equal(counts,df.starts_50ms), "Window mismatch")
expected={"normal":120,"upload":16,"download":16,"slow":16,"burst":16,"spare":16}
require(df.round_id.nunique()==15 and all(g.scenario.value_counts().to_dict()==expected
        for _,g in df.groupby("round_id")), "Schedule mismatch")
df["label"]=(df.scenario!="normal").astype(int)
novel=df.scenario=="spare"
train=(df.round_id<=10) & ~novel
test=(df.round_id>10) & ~novel
df["split"]=np.select([train,test],["train","test"],default="unseen")
df[["session_id","round_id","block","scenario","label","split",*a.columns]].to_csv(
    D/"sessions.csv", index=False)
normal=df[train & df.label.eq(0)]
cat=normal[normal.dst_ip=="172.30.217.3"]
arc=normal[normal.dst_ip=="172.30.217.4"]
require(cat.dst_port.nunique()==arc.dst_port.nunique()==1, "Ambiguous port profile")
# Margins are fixed before evaluating the last five rounds. No held-out rows here.
profile={
    "catalog_port":cat.dst_port.iloc[0], "archive_port":arc.dst_port.iloc[0],
    "cat_up":cat.data_up.max()*1.05, "arc_up":arc.data_up.max()*1.05,
    "cat_down":cat.data_down.max()*1.05, "arc_down":arc.data_down.max()*1.05,
    "arc_ratio":(arc.data_up/arc.data_down).quantile(.99)*1.20,
    "cat_ratio":(cat.data_down/cat.data_up).quantile(.99)*1.20,
    "duration":normal.duration_ms.quantile(.995)*2,
    "pause":normal.write_gap_ms.quantile(.995)*2,
    "segments":normal.segments_up.max(), "rate":normal.starts_50ms.max(),
    "minimum":normal.data_up.min()*.8,
}
with (D/"profile.txt").open("w") as out:
    for key,v in profile.items():
        print(key,format(v,".17g"),file=out)

columns=["duration_ms","pkts_up","pkts_down","ip_up","ip_down","data_up","data_down",
         "segments_up","segments_down","flags_up","flags_down","iat_mean_ms","iat_max_ms",
         "write_gap_ms","starts_50ms","rst"]
X=df[columns].copy()
for port in sorted(df.loc[train,"dst_port"].unique()):
    X[f"port_{port}"]=(df.dst_port==port).astype(int)
y=df.label
dummy=DummyClassifier(strategy="most_frequent").fit(X[train],y[train])
clf=DecisionTreeClassifier(max_depth=6,min_samples_leaf=8,random_state=7319)
clf.fit(X[train],y[train])
t=clf.tree_
with (D/"tree.txt").open("w") as out:
    for i in range(t.node_count):
        name=X.columns[t.feature[i]] if t.feature[i]>=0 else "-"
        p=t.value[i,0,1]/t.value[i,0].sum()
        print(t.children_left[i],t.children_right[i],name,
              format(t.threshold[i],".17g"),format(p,".17g"),file=out)
(D/"tree_readable.txt").write_text(export_text(clf,feature_names=list(X.columns),
        show_weights=True,decimals=6),encoding="utf-8")
# The C++ process consumes only flows.csv, profile.txt and tree.txt.
subprocess.run(["/lab/infer","score",str(D)],check=True)
log=pd.read_csv(D/"journal.tsv",sep="\t",float_precision="round_trip")
require(len(log)==len(df) and log.src_port.is_unique, "Journal mismatch")
z=log.set_index("src_port").loc[df.src_port].reset_index()
ref=clf.predict_proba(X)[:,1]
require(np.allclose(ref,z.p_anomaly,atol=1e-12,rtol=0) and
        np.array_equal(ref>=.5,z.ml), "C++ differs from sklearn")
require(np.array_equal(z.rules|z.ml,z.alarm), "Fusion mismatch")
require(np.allclose(np.maximum(ref,1-ref),z.confidence) and
        (z.rule_ids.ne("-")==z.rules).all(), "Explanation mismatch")
for col in ["ml","rules","alarm","agreement","rule_ids","p_anomaly"]:
    df[col]=z[col]
df["dummy"]=dummy.predict(X)
df[["session_id","src_port","round_id","scenario","split","label","dummy","ml","rules","alarm",
    "p_anomaly","agreement","rule_ids"]].to_csv(D/"predictions.csv",index=False)

def metrics(subset):
    r={}
    for col in ["dummy","ml","rules","alarm"]:
        yy,pp=subset.label,subset[col]
        r[col]=dict(n=len(yy),matrix=confusion_matrix(yy,pp,labels=[0,1]).tolist(),
                    accuracy=accuracy_score(yy,pp),precision=precision_score(yy,pp,zero_division=0),
                    recall=recall_score(yy,pp,zero_division=0),f1=f1_score(yy,pp,zero_division=0))
    return r
def summary(mask):
    return {str(k):{"n":len(g), **{c:int(g[c].sum()) for c in ["ml","rules","alarm"]}}
            for k,g in df[mask].groupby("scenario")}
def hits(mask):
    return {f"R{i:02}":int(df.loc[mask,"rule_ids"].str.split(",").apply(
            lambda parts:f"R{i:02}" in parts).sum()) for i in range(1,15)}
record={
    "versions":{"python":platform.python_version(),"numpy":np.__version__,
                "pandas":pd.__version__,"sklearn":sklearn.__version__,
                "g++":subprocess.check_output(["g++","-dumpfullversion"],text=True).strip()},
    "capture":audit,"first_ns":int(ts[0]),"span_s":float((ts[-1]-ts[0])/1e9),
    "counts":df.split.value_counts().to_dict(),"normal_calibration":len(normal),
    "features":list(X.columns),"depth":int(clf.get_depth()),"leaves":int(clf.get_n_leaves()),
    "importance":{k:float(v) for k,v in zip(X.columns,clf.feature_importances_) if v>0},
    "train":metrics(df[train]),"test":metrics(df[test]),"unseen":metrics(df[novel]),
    "unseen_with_test_normal":metrics(df[novel | (test & df.label.eq(0))]),
    "test_by_scenario":summary(test),"unseen_by_scenario":summary(novel),
    "test_agreement":pd.crosstab(df.loc[test,"agreement"],y[test]).to_dict(orient="index"),
    "unseen_agreement":df.loc[novel,"agreement"].value_counts().to_dict(),
    "test_rule_hits":hits(test),"unseen_rule_hits":hits(novel),"all_rule_hits":hits(df.label>=0),
    "cpp_max_abs_error":float(abs(z.p_anomaly-ref).max()),
}
save("metrics.json",record)
print(json.dumps({k:record[k] for k in ["test","unseen_by_scenario","cpp_max_abs_error"]},indent=2))
