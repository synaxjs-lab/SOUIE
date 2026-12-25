"""Command-line verification entrypoint; no GUI dependency."""
import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .engine import scan, ScanError
from .reports import export_report
from .dependencies import load_advisories, AdvisoryError

def main(argv=None):
    p = argparse.ArgumentParser(description="SOUIE: offline static project verification")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="Analyze a local folder or ZIP without executing it")
    v.add_argument("source")
    v.add_argument("--mode", choices=["quick","standard","deep"], default="standard")
    v.add_argument("--require-complete", action="store_true", help="Exit 3 for incomplete supported analysis or unknown inventory; not a security pass.")
    v.add_argument("--output", "-o", type=Path, help="Destination .json, .html, .png or .pdf")
    v.add_argument("--format", choices=["json","html","png","pdf","summary"], help="Export format; inferred from extension")
    v.add_argument("--advisories", type=Path, help="Optional local OSV JSON record/array (exact affected versions only)")
    v.add_argument("--strict", action="store_true", help="Return exit code 1 when findings, local advisory matches or framework review candidates are present")
    args = p.parse_args(argv)
    try:
        index=load_advisories(args.advisories) if args.advisories else None
        result = scan(args.source, args.mode, advisories=index)
        if args.output:
            fmt = args.format or args.output.suffix.lower().lstrip(".")
            file = export_report(result, args.output, fmt)
            print(f"Report written: {file.name}", file=sys.stderr)
        else:
            print(json.dumps(result, ensure_ascii=True, indent=2))
        if args.require_complete and (not result["stats"]["scan_complete_within_scope"] or not result["stats"]["inventory_complete"] or result["stats"]["findings_truncated"]):return 3
        return 1 if args.strict and (result["findings"] or result["dependencies"]["matches"] or result["frameworks"]["review_count"]) else 0
    except (ScanError, OSError, ValueError, ImportError) as err:
        print("SOUIE: "+(str(err) if isinstance(err, (ScanError,AdvisoryError)) else "Unable to generate report; check destination, format and dependencies."), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
