#!/usr/bin/env python3
"""Verify Sigma rules against real EVTX-ATTACK-SAMPLES captures, official sigma-cli,
compiled KQL outputs, and sigmarun v0.3.0.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "rules" / "sigma" / "windows"
KQL_DIR = ROOT / "rules" / "kql" / "windows"
JSONL_DIR = ROOT / "data" / "jsonl"

# Ground-truth EventRecordIDs verified from the 10 EVTX-ATTACK-SAMPLES binaries.
EXPECTED_RECORDS = {
    "d8fb1a06-cf5a-4fd6-8c2a-8b5a996fc536": {("CA_DCSync_4662.jsonl", "202791"), ("CA_DCSync_4662.jsonl", "202792"), ("CA_DCSync_4662.jsonl", "202793")},
    "0b0eae31-4e7e-4379-9b1f-410757cf0a30": {("CA_hashdump_4663_4656_lsass_access.jsonl", "314461"), ("CA_hashdump_4663_4656_lsass_access.jsonl", "314462")},
    "842ba4ad-5519-40ae-a8f4-144ca67906d2": {("DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.jsonl", "20013")},
    "f63c8ce5-4af5-4d2d-b8f9-a8e9703f0301": {("DE_1102_security_log_cleared.jsonl", "452811"), ("LM_4624_mimikatz_sekurlsa_pth_source_machine.jsonl", "432901")},
    "241072ae-72c2-406a-8cbd-bb26a288f8a0": {("DE_104_system_log_cleared.jsonl", "27736")},
    "b35e3a4b-3027-4e4e-ad39-a46428684413": {("DE_Powershell_CLM_Disabled_Sysmon_12.jsonl", "18527")},
    "f6e412cc-1afb-422f-8e46-ee6eb37ca86f": {
        ("exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.jsonl", "4126"),
        ("exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.jsonl", "4127"),
    },
    "56d0f91d-7a8b-44de-8e56-e7d840946269": {("LM_4624_mimikatz_sekurlsa_pth_source_machine.jsonl", "432903")},
    "f7d54a84-445f-4d7e-a87b-67fca7077918": {
        ("LM_5145_Remote_FileCopy.jsonl", "438297"),
        ("LM_5145_Remote_FileCopy.jsonl", "438298"),
        ("LM_5145_Remote_FileCopy.jsonl", "438332"),
        ("LM_5145_Remote_FileCopy.jsonl", "438333"),
    },
    "2cfbd152-5927-48ac-a0c4-0a70d6f83204": {
        ("Network_Service_Guest_added_to_admins_4732.jsonl", "191029"),
        ("Network_Service_Guest_added_to_admins_4732.jsonl", "191030"),
    },
    "c496c5b8-4c00-4871-8d19-8bc5c8c99cd1": {("exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.jsonl", "4129")},
}


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)


def default_sigmarun() -> str:
    env_bin = os.environ.get("SIGMARUN_BIN")
    if env_bin:
        return env_bin
    found = shutil.which("sigmarun")
    if found:
        return found
    sibling = ROOT.parent / "tools" / "sigmarun" / "bin" / "sigmarun"
    return str(sibling)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify real EVTX detections")
    ap.add_argument("--sigmarun", default=default_sigmarun())
    args = ap.parse_args()

    # 1. Verify SHA-256 checksums of downloaded EVTXs
    f_res = run_cmd([sys.executable, "scripts/fetch_evtx_samples.py", "--verify-only"])
    if f_res.returncode != 0:
        print(f"[FAIL] EVTX checksum verification failed:\n{f_res.stderr}")
        return 1
    print("[PASS] Verified SHA-256 checksums of all 10 EVTX-ATTACK-SAMPLES files")

    # 2. Official sigma check (0 errors, 0 issues)
    sc_res = run_cmd(["sigma", "check", "--fail-on-error", "--fail-on-issues", str(SIGMA_DIR)])
    if sc_res.returncode != 0:
        print(f"[FAIL] sigma check failed:\n{sc_res.stdout}\n{sc_res.stderr}")
        return 1
    print("[PASS] official sigma check: 0 errors, 0 issues across 11 rules")

    # 3. Verify compiled KQL parity
    sigma_files = sorted(SIGMA_DIR.glob("*.yml"))
    for yml in sigma_files:
        kql = KQL_DIR / f"{yml.stem}.kql"
        if not kql.is_file() or kql.stat().st_size == 0:
            print(f"[FAIL] Missing compiled KQL for {yml.name}")
            return 1
    print(f"[PASS] KQL parity: {len(sigma_files)}/{len(sigma_files)} compiled .kql queries present")

    # 4. Run sigmarun hunt across all 1,010 real EVTX events
    jsonl_files = sorted(JSONL_DIR.glob("*.jsonl"))
    if len(jsonl_files) != 10:
        print(f"[FAIL] Expected 10 JSONL files in {JSONL_DIR}, found {len(jsonl_files)}")
        return 1

    # Index EventRecordIDs by (filename, 1-based line number)
    rec_index: dict[tuple[str, int], str] = {}
    for jf in jsonl_files:
        for idx, raw in enumerate(jf.read_text(encoding="utf-8").splitlines(), start=1):
            if raw.strip():
                rec_index[(jf.name, idx)] = json.loads(raw).get("EventRecordID", "")

    sr_res = run_cmd([
        args.sigmarun,
        "hunt",
        "--no-builtin",
        "--rules",
        str(SIGMA_DIR),
        "--json",
        *[str(jf) for jf in jsonl_files],
    ])
    if sr_res.returncode != 0:
        print(f"[FAIL] sigmarun hunt failed:\n{sr_res.stderr}")
        return 1

    report = json.loads(sr_res.stdout)
    observed: dict[str, set[tuple[str, str]]] = {}
    for f in report.get("findings", []):
        rid = f["rule_id"]
        src_name = Path(f["source"]).name
        ev_rec_id = rec_index[(src_name, int(f["line"]))]
        observed.setdefault(rid, set()).add((src_name, ev_rec_id))

    if observed != EXPECTED_RECORDS:
        print("[FAIL] Observed real-EVTX hits differ from expected EventRecordIDs:")
        for rid in sorted(set(observed) | set(EXPECTED_RECORDS)):
            exp = EXPECTED_RECORDS.get(rid, set())
            obs = observed.get(rid, set())
            if exp != obs:
                print(f"  {rid}: expected={sorted(exp)}, observed={sorted(obs)}")
        return 1

    print(
        f"[PASS] sigmarun hunt: {report['hits']} exact hits across {report['rules_loaded']} rules "
        f"x {report['events_scanned']} real Windows events (0 background FPs)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
