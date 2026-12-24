"""End-to-end smoke test: runs every built-in sample through the live Mantra-X API.

Usage:  .venv/Scripts/python.exe scripts/smoke_test.py [base_url]
"""
from __future__ import annotations

import sys
import time

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8123"


def main() -> None:
    health = httpx.get(f"{BASE}/api/health", timeout=10).json()
    print("health:", health)
    samples = httpx.get(f"{BASE}/api/samples", timeout=10).json()["samples"]
    matched = 0
    for s in samples:
        t0 = time.time()
        r = httpx.post(f"{BASE}/api/analyze", json={"email_text": s["text"]}, timeout=200)
        dt = time.time() - t0
        if r.status_code != 200:
            print(f"FAIL {s['id']}: HTTP {r.status_code} {r.text[:200]}")
            continue
        d = r.json()
        vt = [(c["domain"], c["status"]) for c in d["threat_intel"]["checked"]]
        ml_label = d["ml"]["label"] if d["ml"] else None
        print(
            f"{s['id']:<18} expected={s['tag']:<10} got={d['verdict']:<10} "
            f"risk={d['risk_score']:>3} conf={d['confidence']:.2f} "
            f"ml={ml_label:<10} ai={d['ai_model']} err={d['ai_error']} "
            f"{dt:.1f}s vt={vt}"
        )
        if s["tag"] == d["verdict"]:
            matched += 1
    print(f"\n{matched}/{len(samples)} samples matched their expected tag")


if __name__ == "__main__":
    main()
