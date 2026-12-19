"""Full-data artefact census of the synthesized RBA dataset (all 31.3M rows)."""
import json, re, sys, zipfile, time
from collections import Counter, defaultdict
import pyarrow as pa, pyarrow.csv as pacsv, pyarrow.compute as pc
import pandas as pd

Z = sys.argv[1]; OUT = sys.argv[2]
cols = ["Login Timestamp", "User ID", "IP Address", "Country", "ASN", "User Agent String", "Browser Name and Version",
        "OS Name and Version", "Device Type", "Login Successful", "Is Attack IP", "Is Account Takeover"]
fh = zipfile.ZipFile(Z).open("rba-dataset.csv")
r = pacsv.open_csv(fh, read_options=pacsv.ReadOptions(block_size=64 << 20),
    convert_options=pacsv.ConvertOptions(include_columns=cols, column_types={"Login Timestamp": pa.string(), "User ID": pa.int64(), "ASN": pa.string()},
                                         strings_can_be_null=True))
def bfam(b):
    b = (b or "").lower()
    for k in ["chrome mobile ios", "chrome mobile", "samsung internet", "mobile safari", "android", "edge", "ie ", "safari", "firefox mobile", "firefox", "chrome", "opera"]:
        if b.startswith(k.strip()): return k.strip()
    return "other"
def ofam(o):
    o = (o or "").lower()
    for k in ["ios", "android", "windows", "mac os x", "chrome os", "linux", "ubuntu"]:
        if o.startswith(k): return k
    return "other"
IMPOSSIBLE = {("mobile safari", "android"), ("mobile safari", "windows"), ("mobile safari", "linux"), ("chrome mobile ios", "android"),
              ("chrome mobile ios", "windows"), ("chrome mobile ios", "mac os x"), ("android", "ios"), ("android", "windows"),
              ("android", "mac os x"), ("chrome mobile", "ios"), ("chrome mobile", "windows"), ("chrome mobile", "mac os x"),
              ("samsung internet", "ios"), ("samsung internet", "mac os x"), ("samsung internet", "windows"), ("ie", "mac os x"),
              ("ie", "ios"), ("ie", "android"), ("ie", "linux"), ("edge", "linux"), ("safari", "windows"), ("safari", "android"), ("safari", "linux")}
pair_cnt = Counter(); pair_ato = Counter()
tup_all = Counter(); ua_all = Counter(); n = 0; n_ok = 0
ato_rows = []
month_all = Counter(); month_ato = Counter()
ver_parts_all = Counter(); ver_parts_ato = Counter()
t0 = time.time()
for b in r:
    df = b.to_pandas()
    n += len(df)
    lab = df["Is Account Takeover"].astype(bool)
    ok = df["Login Successful"].astype(bool)
    n_ok += int(ok.sum())
    pairs = list(zip(df["Browser Name and Version"].map(bfam), df["OS Name and Version"].map(ofam)))
    pair_cnt.update(pairs)
    tup = list(zip(df["Browser Name and Version"], df["OS Name and Version"], df["Device Type"]))
    tup_all.update(tup)
    ua_all.update(df["User Agent String"].tolist())
    vp = df["Browser Name and Version"].fillna("").str.count(r"\.") + 1
    ver_parts_all.update(vp.tolist())
    month_all.update(df["Login Timestamp"].str.slice(0, 7).tolist())
    if lab.any():
        a = df[lab]
        ato_rows.append(a)
        pair_ato.update([p for p, l in zip(pairs, lab) if l])
        ver_parts_ato.update(vp[lab].tolist())
        month_ato.update(a["Login Timestamp"].str.slice(0, 7).tolist())
A = pd.concat(ato_rows)
res = {"rows": n, "successful": n_ok, "ato_rows": len(A), "ato_users": int(A["User ID"].nunique()), "ato_successful": int(A["Login Successful"].astype(bool).sum()),
       "ato_attack_ip": int(A["Is Attack IP"].astype(bool).sum()), "secs": round(time.time() - t0)}
# fingerprint concentration
at = Counter(zip(A["Browser Name and Version"], A["OS Name and Version"], A["Device Type"]))
res["ato_distinct_tuples"] = len(at)
res["ato_top_tuples"] = [{"browser": k[0], "os": k[1], "device": k[2], "ato": v, "all_rows": tup_all[k], "lift": (v / len(A)) / (tup_all[k] / n)} for k, v in at.most_common(8)]
ua_a = Counter(A["User Agent String"])
res["ato_distinct_ua_strings"] = len(ua_a)
res["ato_top_ua"] = [{"ua": k[:120], "ato": v, "all_rows": ua_all[k]} for k, v in ua_a.most_common(5)]
res["ato_rows_with_ua_shared_by_other_ato"] = int(sum(v for v in ua_a.values() if v > 1))
res["ato_countries"] = Counter(A["Country"]).most_common(8)
res["ato_asns"] = Counter(A["ASN"]).most_common(8)
res["ato_distinct_asn"] = int(A["ASN"].nunique()); res["ato_distinct_ip"] = int(A["IP Address"].nunique())
# semantic consistency
imp_all = sum(v for k, v in pair_cnt.items() if k in IMPOSSIBLE)
imp_ato = sum(v for k, v in pair_ato.items() if k in IMPOSSIBLE)
res["implausible_os_browser_share_all"] = imp_all / n
res["implausible_os_browser_share_ato"] = imp_ato / len(A)
res["top_implausible_pairs"] = [(f"{k[0]} on {k[1]}", v) for k, v in pair_cnt.most_common() if k in IMPOSSIBLE][:8]
res["browser_version_parts_all"] = {int(k): v for k, v in sorted(ver_parts_all.items())}
res["browser_version_parts_ato"] = {int(k): v for k, v in sorted(ver_parts_ato.items())}
res["month_all"] = dict(sorted(month_all.items())); res["month_ato"] = dict(sorted(month_ato.items()))
json.dump(res, open(OUT, "w"), indent=1, default=str)
print(json.dumps({k: v for k, v in res.items() if k not in ("month_all", "month_ato")}, indent=1, default=str))
