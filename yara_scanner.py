#!/usr/bin/env python3
"""
YARA Rule Scanner
-----------------
Compiles one YARA rule file (or a whole folder of them) and scans a file or
directory with it, reporting which rules matched, their metadata, and
(optionally) exactly which strings matched and where.

YARA is the industry-standard pattern-matching language for malware
detection: analysts write rules that describe what a malware family (or a
suspicious behavior) looks like, then run them across files at scale.

This tool only reads file bytes - it never executes anything - so it is safe
to point at any file, including real malware samples, as long as you don't
run them.

Usage:
    python3 yara_scanner.py rules/ path/to/file_or_folder
    python3 yara_scanner.py rules/ path/to/folder --recursive --strings
    python3 yara_scanner.py rules/process_injection_apis.yar sample.bin --json

Exit codes:
    0  scan finished, no rule matched
    1  scan finished, at least one rule matched
    2  error (bad rules, missing path, ...)
"""

import argparse
import json
import sys
from pathlib import Path

try:
    import yara
except ImportError:
    print("This tool requires the 'yara-python' library. Install it with:")
    print("    pip install -r requirements.txt")
    sys.exit(2)

RULE_EXTENSIONS = {".yar", ".yara"}
DEFAULT_TIMEOUT = 60
DEFAULT_MAX_SIZE_MB = 200
DEFAULT_MAX_INSTANCES = 5


class ScanSetupError(Exception):
    """Raised when rules or targets can't be loaded (maps to exit code 2)."""


def compile_rules(rules_path: Path) -> "yara.Rules":
    """Compile a single .yar file, or every .yar/.yara file under a folder."""
    if not rules_path.exists():
        raise ScanSetupError(f"Rules path '{rules_path}' does not exist.")

    try:
        if rules_path.is_file():
            return yara.compile(filepath=str(rules_path))

        rule_files = sorted(
            p for p in rules_path.rglob("*") if p.is_file() and p.suffix.lower() in RULE_EXTENSIONS
        )
        if not rule_files:
            raise ScanSetupError(f"No .yar/.yara files found in '{rules_path}'.")

        # One namespace per file, so two files can define a rule with the same name.
        namespaces = {p.relative_to(rules_path).as_posix(): str(p) for p in rule_files}
        return yara.compile(filepaths=namespaces)
    except yara.Error as e:
        raise ScanSetupError(f"Could not compile rules: {e}") from e


def collect_files(target: Path, recursive: bool) -> list:
    """Return the list of regular files to scan."""
    if not target.exists():
        raise ScanSetupError(f"Target '{target}' does not exist.")
    if target.is_file():
        return [target]
    pattern = target.rglob("*") if recursive else target.iterdir()
    return sorted(p for p in pattern if p.is_file())


def printable(data: bytes, limit: int = 48) -> str:
    """Render matched bytes safely: UTF-16 text is decoded, other bytes become dots."""
    if len(data) >= 4 and len(data) % 2 == 0 and all(b == 0 for b in data[1::2]):
        text = data.decode("utf-16-le", errors="replace")
    else:
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return text[:limit] + ("..." if len(text) > limit else "")


def describe_match(match: "yara.Match", max_instances: int) -> dict:
    """Turn a yara.Match into a plain, JSON-friendly dict."""
    strings = []
    for string_match in match.strings:
        for instance in string_match.instances[:max_instances]:
            strings.append(
                {
                    "identifier": string_match.identifier,
                    "offset": instance.offset,
                    "data": printable(instance.matched_data),
                }
            )
    return {
        "rule": match.rule,
        "namespace": match.namespace,
        "tags": list(match.tags),
        "meta": dict(match.meta),
        "strings": strings,
    }


def scan_file(rules: "yara.Rules", path: Path, timeout: int, max_instances: int) -> list:
    """Scan one file and return a list of match dicts (empty if clean)."""
    matches = rules.match(str(path), timeout=timeout)
    return [describe_match(m, max_instances) for m in matches]


def scan_all(rules, files: list, timeout: int, max_size_mb: int, max_instances: int) -> dict:
    """Scan every file, collecting matches, errors, and skipped files."""
    results, errors, skipped = [], [], []
    max_bytes = max_size_mb * 1024 * 1024

    for path in files:
        try:
            if path.stat().st_size > max_bytes:
                skipped.append({"file": str(path), "reason": f"larger than {max_size_mb} MB"})
                continue
            matches = scan_file(rules, path, timeout, max_instances)
        except (OSError, yara.Error) as e:
            errors.append({"file": str(path), "error": str(e)})
            continue
        if matches:
            results.append({"file": str(path), "matches": matches})

    return {
        "files_scanned": len(files) - len(skipped) - len(errors),
        "files_with_matches": len(results),
        "results": results,
        "errors": errors,
        "skipped": skipped,
    }


def print_text_report(report: dict, show_strings: bool) -> None:
    for entry in report["results"]:
        print(f"\n[MATCH] {entry['file']}")
        for m in entry["matches"]:
            tags = f" [{', '.join(m['tags'])}]" if m["tags"] else ""
            severity = m["meta"].get("severity")
            sev = f"  severity={severity}" if severity else ""
            print(f"  - {m['rule']}{tags}{sev}")
            if "description" in m["meta"]:
                print(f"      {m['meta']['description']}")
            if show_strings:
                for s in m["strings"]:
                    print(f"      {s['identifier']} @ {hex(s['offset'])}: {s['data']}")

    for err in report["errors"]:
        print(f"[ERROR] {err['file']}: {err['error']}", file=sys.stderr)
    for skip in report["skipped"]:
        print(f"[SKIPPED] {skip['file']}: {skip['reason']}", file=sys.stderr)

    print(
        f"\nScanned {report['files_scanned']} file(s): "
        f"{report['files_with_matches']} with matches, "
        f"{len(report['errors'])} error(s), {len(report['skipped'])} skipped."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan files with YARA rules and report which rules matched."
    )
    parser.add_argument("rules", help="A .yar/.yara file, or a folder containing them")
    parser.add_argument("target", help="File or folder to scan")
    parser.add_argument("-r", "--recursive", action="store_true", help="Scan folders recursively")
    parser.add_argument(
        "-s", "--strings", action="store_true", help="Show which strings matched and at what offset"
    )
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Per-file scan timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--max-size-mb",
        type=int,
        default=DEFAULT_MAX_SIZE_MB,
        help=f"Skip files larger than this many MB (default: {DEFAULT_MAX_SIZE_MB})",
    )
    parser.add_argument(
        "--max-instances",
        type=int,
        default=DEFAULT_MAX_INSTANCES,
        help=f"Max matches shown per string (default: {DEFAULT_MAX_INSTANCES})",
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    try:
        rules = compile_rules(Path(args.rules))
        files = collect_files(Path(args.target), args.recursive)
    except ScanSetupError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    report = scan_all(rules, files, args.timeout, args.max_size_mb, args.max_instances)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_text_report(report, args.strings)

    return 1 if report["results"] else 0


if __name__ == "__main__":
    sys.exit(main())
