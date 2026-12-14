#!/usr/bin/env python3
"""Compile Sigma rules into KQL files via official sigma-cli + pySigma-backend-kusto."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile Sigma YAML rules to KQL using sigma convert")
    ap.add_argument("--sigma-dir", type=Path, default=ROOT / "rules" / "sigma" / "windows")
    ap.add_argument("--kql-dir", type=Path, default=ROOT / "rules" / "kql" / "windows")
    ap.add_argument("--pipeline", type=Path, default=ROOT / "pipelines" / "sentinel_tables.yml")
    args = ap.parse_args()

    args.kql_dir.mkdir(parents=True, exist_ok=True)
    rules = sorted(args.sigma_dir.glob("*.yml"))
    if not rules:
        print(f"No rules found in {args.sigma_dir}", file=sys.stderr)
        return 1

    for yml in rules:
        cmd = [
            "sigma",
            "convert",
            "-t",
            "kusto",
            "-p",
            str(args.pipeline),
            "-p",
            "azure_monitor",
            str(yml),
        ]
        res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)
        if res.returncode != 0:
            print(f"[FAIL] {yml.name}: {res.stderr.strip()}", file=sys.stderr)
            return 1

        kql_body = res.stdout.strip()
        if not kql_body:
            print(f"[FAIL] {yml.name}: empty KQL output", file=sys.stderr)
            return 1

        out_path = args.kql_dir / f"{yml.stem}.kql"
        header = (
            f"// Compiled from rules/sigma/windows/{yml.name}\n"
            f"// Command: sigma convert -t kusto -p pipelines/sentinel_tables.yml -p azure_monitor rules/sigma/windows/{yml.name}\n\n"
        )
        out_path.write_text(header + kql_body + "\n", encoding="utf-8")
        print(f"[OK] {yml.stem}.kql ({len(kql_body.splitlines())} lines)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
