#!/usr/bin/env python3
"""Parse real Windows .evtx binary logs into normalized JSONL using python-evtx."""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import Evtx.Evtx as evtx


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_evtx_record(xml_str: str, source_name: str) -> dict[str, Any]:
    root = ET.fromstring(xml_str)
    rec: dict[str, Any] = {"SourceEvtx": source_name}

    sys_el = None
    event_data_el = None
    user_data_el = None
    for child in root:
        name = strip_ns(child.tag)
        if name == "System":
            sys_el = child
        elif name == "EventData":
            event_data_el = child
        elif name == "UserData":
            user_data_el = child

    if sys_el is not None:
        for elem in sys_el:
            tag = strip_ns(elem.tag)
            if tag == "Provider":
                rec["Provider"] = elem.attrib.get("Name", "")
            elif tag == "EventID":
                rec["EventID"] = (elem.text or "").strip()
            elif tag == "TimeCreated":
                rec["TimeCreated"] = elem.attrib.get("SystemTime", "")
            elif tag == "EventRecordID":
                rec["EventRecordID"] = (elem.text or "").strip()
            elif tag == "Channel":
                rec["Channel"] = (elem.text or "").strip()
            elif tag == "Computer":
                rec["Computer"] = (elem.text or "").strip()
            elif tag == "Security":
                uid = elem.attrib.get("UserID", "")
                if uid:
                    rec["SecurityUserID"] = uid

    if event_data_el is not None:
        unnamed_idx = 0
        for data in event_data_el:
            if strip_ns(data.tag) != "Data":
                continue
            key = data.attrib.get("Name")
            val = (data.text or "").strip()
            if key:
                rec[key] = val
            else:
                rec[f"Data_{unnamed_idx}"] = val
                unnamed_idx += 1

    if user_data_el is not None:
        for block in user_data_el:
            for sub in block:
                key = strip_ns(sub.tag)
                val = (sub.text or "").strip()
                if key and key not in rec:
                    rec[key] = val

    return rec


def convert_file(evtx_path: Path, out_path: Path) -> int:
    count = 0
    lines: list[str] = []
    with evtx.Evtx(str(evtx_path)) as log:
        for record in log.records():
            obj = parse_evtx_record(record.xml(), evtx_path.name)
            lines.append(json.dumps(obj, ensure_ascii=False))
            count += 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return count


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert .evtx files to JSONL")
    ap.add_argument("--in-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()

    evtx_files = sorted(args.in_dir.glob("*.evtx"))
    if not evtx_files:
        print(f"No .evtx files found in {args.in_dir}", file=sys.stderr)
        return 1

    total = 0
    for f in evtx_files:
        out_file = args.out_dir / f"{f.stem}.jsonl"
        n = convert_file(f, out_file)
        total += n
        print(f"[OK] {f.name:<60} -> {n:>5} real events ({out_file.name})")
    print(f"Converted {len(evtx_files)} EVTX files ({total} total events)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
