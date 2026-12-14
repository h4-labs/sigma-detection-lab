#!/usr/bin/env python3
"""Fetch real Windows .evtx attack captures from sbousseaden/EVTX-ATTACK-SAMPLES
into data/evtx/ (gitignored) and verify SHA-256 integrity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVTX_DIR = ROOT / "data" / "evtx"
MANIFEST_PATH = ROOT / "scripts" / "evtx_manifest.json"
RAW_BASE = "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/"

SAMPLES = [
    {
        "local_name": "CA_DCSync_4662.evtx",
        "repo_path": "Credential Access/CA_DCSync_4662.evtx",
        "mitre": "T1003.006",
    },
    {
        "local_name": "CA_hashdump_4663_4656_lsass_access.evtx",
        "repo_path": "Credential Access/CA_hashdump_4663_4656_lsass_access.evtx",
        "mitre": "T1003.001",
    },
    {
        "local_name": "DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx",
        "repo_path": "Defense Evasion/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx",
        "mitre": "T1003.001",
    },
    {
        "local_name": "DE_1102_security_log_cleared.evtx",
        "repo_path": "Defense Evasion/DE_1102_security_log_cleared.evtx",
        "mitre": "T1070.001",
    },
    {
        "local_name": "DE_104_system_log_cleared.evtx",
        "repo_path": "Defense Evasion/DE_104_system_log_cleared.evtx",
        "mitre": "T1070.001",
    },
    {
        "local_name": "DE_Powershell_CLM_Disabled_Sysmon_12.evtx",
        "repo_path": "Defense Evasion/DE_Powershell_CLM_Disabled_Sysmon_12.evtx",
        "mitre": "T1562.001",
    },
    {
        "local_name": "exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx",
        "repo_path": "Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx",
        "mitre": "T1218.005",
    },
    {
        "local_name": "LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx",
        "repo_path": "Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx",
        "mitre": "T1550.002",
    },
    {
        "local_name": "LM_5145_Remote_FileCopy.evtx",
        "repo_path": "Lateral Movement/LM_5145_Remote_FileCopy.evtx",
        "mitre": "T1021.002",
    },
    {
        "local_name": "Network_Service_Guest_added_to_admins_4732.evtx",
        "repo_path": "Persistence/Network_Service_Guest_added_to_admins_4732.evtx",
        "mitre": "T1098",
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def download_sample(repo_path: str, dest: Path) -> None:
    quoted = "/".join(urllib.parse.quote(part) for part in repo_path.split("/"))
    url = RAW_BASE + quoted
    req = urllib.request.Request(url, headers={"User-Agent": "detection-engineering-lab"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
    if not data.startswith(b"ElfFile"):
        raise ValueError(f"{repo_path}: unexpected header (not an EVTX ElfFile)")
    dest.write_bytes(data)


def main() -> int:
    ap = argparse.ArgumentParser(description="Download and verify real EVTX attack samples")
    ap.add_argument("--verify-only", action="store_true", help="Verify existing files against evtx_manifest.json")
    ap.add_argument("--write-manifest", action="store_true", help="Write/update scripts/evtx_manifest.json")
    args = ap.parse_args()

    EVTX_DIR.mkdir(parents=True, exist_ok=True)
    expected: dict[str, str] = {}
    if MANIFEST_PATH.is_file() and not args.write_manifest:
        for item in json.loads(MANIFEST_PATH.read_text(encoding="utf-8")):
            expected[item["local_name"]] = item["sha256"]

    manifest_out = []
    for sample in SAMPLES:
        dest = EVTX_DIR / sample["local_name"]
        if not dest.is_file():
            if args.verify_only:
                print(f"[MISSING] {dest}", file=sys.stderr)
                return 1
            print(f"[FETCH] {sample['repo_path']} -> {dest.name}")
            download_sample(sample["repo_path"], dest)

        digest = sha256_file(dest)
        size = dest.stat().st_size
        if expected and sample["local_name"] in expected:
            if digest != expected[sample["local_name"]]:
                print(f"[FAIL] SHA-256 mismatch for {dest.name}", file=sys.stderr)
                return 1

        manifest_out.append({
            "local_name": sample["local_name"],
            "repo_path": sample["repo_path"],
            "mitre": sample["mitre"],
            "bytes": size,
            "sha256": digest,
        })
        print(f"[OK] {dest.name:<60} {size:>9} B  sha256={digest[:16]}...")

    if args.write_manifest or not MANIFEST_PATH.is_file():
        MANIFEST_PATH.write_text(json.dumps(manifest_out, indent=2) + "\n", encoding="utf-8")
        print(f"[OK] Wrote {MANIFEST_PATH.relative_to(ROOT)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
