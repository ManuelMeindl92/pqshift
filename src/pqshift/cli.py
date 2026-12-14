"""Command-line interface.

    pqshift scan [PATH ...] [--format text|json|sarif|cbom|markdown] [-o FILE]
    pqshift scan . --write-baseline .pqshift-baseline.json
    pqshift scan . --baseline .pqshift-baseline.json
    pqshift tls HOST[:PORT] ...
    pqshift rules
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Optional, Sequence

from . import __version__, baseline
from .engine import ScanOptions, scan
from .models import ScanResult, Severity
from .reporters import FORMATS, get_reporter
from .rules import RULES_BY_ID, all_rule_ids, describe

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _common_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("-f", "--format", choices=FORMATS, default="text")
    p.add_argument("-o", "--output", help="write the report to FILE instead of stdout")
    p.add_argument("--fail-on", default="high", metavar="SEVERITY",
                   help="exit 1 if a finding at or above SEVERITY exists "
                        "(critical|high|medium|low|never; default: high)")
    p.add_argument("--min-severity", default="info", metavar="SEVERITY",
                   help="hide findings below SEVERITY (default: info)")
    p.add_argument("--disable", action="append", default=[], metavar="RULE",
                   help="disable a rule id, e.g. --disable PQS501 (repeatable)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqshift",
        description="Find quantum-vulnerable cryptography and plan the migration to "
                    "post-quantum algorithms.",
    )
    parser.add_argument("--version", action="version", version=f"pqshift {__version__}")
    sub = parser.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan source code, configs, certificates and keys")
    s.add_argument("paths", nargs="*", default=["."])
    s.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB",
                   help="exclude paths matching GLOB (repeatable)")
    s.add_argument("--no-tests", action="store_true",
                   help="skip test code and fixtures entirely (by default they are "
                        "reported, capped at severity LOW)")
    s.add_argument("--include-vendored", action="store_true",
                   help="also scan node_modules, vendor, .venv, ...")
    s.add_argument("--follow-symlinks", action="store_true",
                   help="also scan files behind symbolic links that point outside the scanned "
                        "folder, e.g. /etc/ssl/certs. Off by default, so a link in an untrusted "
                        "repository cannot make pqshift read other files on the machine")
    s.add_argument("--baseline", metavar="FILE",
                   help="hide findings already listed in this baseline file and report "
                        "only new ones")
    s.add_argument("--write-baseline", metavar="FILE",
                   help="save all current findings to FILE as the accepted baseline, then exit")
    s.add_argument("-v", "--verbose", action="store_true", help="print parse errors")
    _common_output(s)

    t = sub.add_parser("tls", help="inspect live TLS endpoints (protocol + certificate)")
    t.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    t.add_argument("--timeout", type=float, default=8.0)
    _common_output(t)

    r = sub.add_parser("rules", help="list all detection rules")
    r.add_argument("rule", nargs="?", help="show details for one rule id")
    return parser


def _emit(text: str, output: Optional[str]) -> bool:
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"pqshift: cannot write report to {output}: {exc.strerror or exc}",
                  file=sys.stderr)
            return False
        print(f"pqshift: report written to {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        sys.stdout.flush()
    return True


def _setup_stdout() -> None:
    """Reports contain non-ASCII (arrows, emoji in Markdown). On Windows a redirected
    stdout defaults to cp1252 and would crash, so write UTF-8 when not on a console
    and never fail on an unencodable character."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if stream is sys.stdout and not stream.isatty():
                reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                reconfigure(errors="backslashreplace")
        except (ValueError, OSError):
            pass


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return EXIT_OK
    threshold = Severity.parse(fail_on)
    worst = result.max_severity()
    return EXIT_FINDINGS if worst is not None and worst.rank >= threshold.rank else EXIT_OK


def _cmd_rules(rule: Optional[str]) -> int:
    if rule:
        rid = rule.upper()
        if rid not in all_rule_ids():
            print(f"unknown rule {rule}", file=sys.stderr)
            return EXIT_ERROR
        title, sev, remediation = describe(rid)
        print(f"{rid}  [{sev.value}]  {title}\n\n{remediation}")
        r = RULES_BY_ID.get(rid)
        if r:
            print(f"\nAlgorithm: {r.algorithm}   Threat: {r.threat.value}")
            if r.replacement:
                print(f"Replacement: {r.replacement}")
            for ref in r.references:
                print(f"  - {ref}")
        return EXIT_OK
    for rid in all_rule_ids():
        title, sev, _ = describe(rid)
        print(f"{rid}  {sev.value:8}  {title}")
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    _setup_stdout()
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("pqshift: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # Output piped into e.g. `head`: stop quietly, like other CLI tools.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return EXIT_OK


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    if args.command == "rules":
        return _cmd_rules(args.rule)

    try:
        min_sev = Severity.parse(args.min_severity)
        if args.fail_on != "never":
            Severity.parse(args.fail_on)
    except ValueError as exc:
        parser.error(str(exc))

    if args.command == "scan":
        missing = [p for p in args.paths if not Path(p).exists()]
        if missing:
            print(f"pqshift: path not found: {', '.join(missing)}", file=sys.stderr)
            return EXIT_ERROR
        result = scan(args.paths, ScanOptions(exclude=args.exclude,
                                              include_vendored=args.include_vendored,
                                              follow_symlinks=args.follow_symlinks,
                                              include_tests=not args.no_tests,
                                              min_severity=min_sev,
                                              disabled_rules=[d.upper() for d in args.disable]))
        if args.verbose:
            for err in result.errors:
                print(f"pqshift: {err}", file=sys.stderr)
        links = result.symlinks_skipped
        if links:
            print(f"pqshift: skipped {links} symbolic link(s) pointing outside the scanned "
                  "folder; use --follow-symlinks to scan them", file=sys.stderr)
        if result.files_scanned == 0:
            print("pqshift: warning: no files were scanned (check the path and --exclude)",
                  file=sys.stderr)
        if args.write_baseline:
            n = baseline.write(result, args.write_baseline)
            print(f"pqshift: wrote {n} findings to baseline {args.write_baseline}. Commit it, "
                  f"then scan with --baseline {args.write_baseline} to see only new findings.",
                  file=sys.stderr)
            return EXIT_OK
        if args.baseline:
            try:
                baseline.apply(result, baseline.load(args.baseline))
            except ValueError as exc:
                print(f"pqshift: {exc}", file=sys.stderr)
                return EXIT_ERROR
    else:
        from .scanners.tls import scan_tls

        start = time.monotonic()
        result = ScanResult(targets=args.targets, tool_version=__version__)
        for target in args.targets:
            try:
                found = scan_tls(target, args.timeout)
            except (OSError, ValueError) as exc:
                result.errors.append(f"{target}: {exc}")
                print(f"pqshift: {target}: {exc}", file=sys.stderr)
                continue
            result.files_scanned += 1
            result.findings += [f for f in found
                                if f.severity.rank >= min_sev.rank
                                and f.rule_id not in [d.upper() for d in args.disable]]
        result.duration_ms = int((time.monotonic() - start) * 1000)
        if result.errors and not result.files_scanned:
            return EXIT_ERROR

    if not _emit(get_reporter(args.format)(result), args.output):
        return EXIT_ERROR
    return _exit_code(result, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
