# -*- coding: utf-8 -*-
"""Parse the quota response dumped by gateway.py into 数据\\last_quota.txt."""
import os, re, json, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
QUOTA_FILE = os.path.join(ROOT, "数据", "last_quota.txt")


def parse():
    if not os.path.exists(QUOTA_FILE):
        return {"ok": False, "error": "last_quota.txt not found (open Antigravity quota settings once)"}
    text = open(QUOTA_FILE, "r", encoding="utf-8", errors="replace").read()
    # find first JSON object after the headers
    idx = text.find("{")
    if idx < 0:
        return {"ok": False, "error": "no JSON in quota dump"}
    try:
        data = json.loads(text[idx:])
    except Exception as e:
        return {"ok": False, "error": f"JSON parse error: {e}"}

    groups = []
    for g in data.get("groups", []):
        buckets = []
        for b in g.get("buckets", []):
            frac = b.get("remainingFraction")
            try:
                pct = round(float(frac) * 100, 1) if frac is not None else None
            except Exception:
                pct = None
            buckets.append({
                "id": b.get("bucketId", ""),
                "name": b.get("displayName", ""),
                "window": b.get("window", ""),
                "pct": pct,
                "reset": b.get("resetTime", ""),
            })
        groups.append({
            "name": g.get("displayName", ""),
            "desc": g.get("description", ""),
            "buckets": buckets,
        })
    return {"ok": True, "groups": groups}


if __name__ == "__main__":
    print(json.dumps(parse(), ensure_ascii=False, indent=2))
