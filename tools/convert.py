"""Convert every Sigma rule in sigma/ to Splunk SPL and Microsoft Defender XDR KQL.

Usage:
    python tools/convert.py            # writes build/splunk/*.spl and build/kql/*.kql
    python tools/convert.py --print    # prints the queries instead

Splunk uses the pySigma Windows pipeline (Sysmon/Windows event field names).
KQL is produced for Windows process-creation rules only, because the Defender XDR
pipeline maps them to the DeviceProcessEvents table.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline

ROOT = Path(__file__).resolve().parent.parent


def rule_files() -> list[Path]:
    return sorted((ROOT / "sigma").rglob("*.yml"))


def is_windows_process_creation(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    return "product: windows" in text and "category: process_creation" in text


def convert(path: Path) -> dict[str, str]:
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    out = {"splunk": "\n".join(SplunkBackend(splunk_windows_pipeline()).convert(collection))}
    if is_windows_process_creation(path):
        out["kql"] = "\n".join(KustoBackend(microsoft_xdr_pipeline()).convert(collection))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print", action="store_true", help="print instead of writing files")
    args = parser.parse_args()
    for path in rule_files():
        queries = convert(path)
        for target, query in queries.items():
            if args.print:
                print(f"### {path.stem} [{target}]\n{query}\n")
                continue
            ext = "spl" if target == "splunk" else "kql"
            dest = ROOT / "build" / target / f"{path.stem}.{ext}"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(query + "\n", encoding="utf-8")
    if not args.print:
        print(f"Converted {len(rule_files())} rules into {ROOT / 'build'}")


if __name__ == "__main__":
    main()
