#!/usr/bin/env python3
"""AIFT - AI Forensics Tool: CLI entry point."""

import argparse
import json
import logging
import os
import sqlite3
import sys

# Ensure the project root is on sys.path so that sibling modules resolve.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import APP_NAME, VERSION
import config
import db


logger = logging.getLogger("aift")


# ------------------------------------------------------------------
# CLI sub-command handlers (work without rich)
# ------------------------------------------------------------------

def _cmd_collect(args: argparse.Namespace) -> None:
    """Run collection (or dry-run detection)."""
    from collectors import get_all_collectors, get_detected_collectors
    from schema import CollectionRun
    from datetime import datetime, timezone

    if args.target_home:
        target = os.path.abspath(args.target_home)
        if not os.path.isdir(target):
            print("ERROR: --target-home path does not exist: {}".format(target))
            sys.exit(1)
        config.rebase_home(target)
        print("Offline mode: scanning {}".format(target))

    if args.dry_run:
        print("Detecting available collectors...")
        detected = get_detected_collectors()
        if detected:
            for c in detected:
                print("  [detected] {}".format(c.name))
        else:
            print("  No collectors detected on this system.")
        all_cols = get_all_collectors()
        not_detected = [c for c in all_cols if not c.detect()]
        for c in not_detected:
            print("  [not found] {}".format(c.name))
        return

    detected = get_detected_collectors()
    if not detected:
        print("No collectors detected on this system.")
        return

    print("Running {} collector(s)...".format(len(detected)))
    all_artifacts = []
    errors = []
    collector_names = []

    for collector in detected:
        collector_names.append(collector.name)
        try:
            artifacts = collector.collect()
            all_artifacts.extend(artifacts)
            print("  {} - {} artifacts".format(collector.name, len(artifacts)))
        except (OSError, IOError, ValueError, TypeError, KeyError,
                AttributeError, sqlite3.Error, json.JSONDecodeError) as exc:
            err_msg = "{}: {}".format(collector.name, exc)
            errors.append(err_msg)
            print("  {} - ERROR: {}".format(collector.name, exc))
            if args.verbose:
                logger.exception("Collector %s failed", collector.name)

    if all_artifacts:
        count = db.insert_artifacts_batch(all_artifacts)
        print("Inserted {} artifacts.".format(count))
    else:
        print("No artifacts collected.")

    run = CollectionRun(
        end_time=datetime.now(timezone.utc).isoformat(),
        collectors_run=json.dumps(collector_names),
        total_artifacts=len(all_artifacts),
        errors=json.dumps(errors) if errors else None,
    )
    db.insert_run(run)

    if errors:
        print("Errors:")
        for e in errors:
            print("  - {}".format(e))


def _pick_folder_dialog() -> str:
    """Show a macOS folder picker dialog via osascript. Returns path or empty string."""
    import subprocess
    script = (
        'tell application "System Events"\n'
        '  activate\n'
        '  set theFolder to choose folder with prompt '
        '"Select UAC output folder or extracted evidence:"\n'
        '  return POSIX path of theFolder\n'
        'end tell'
    )
    try:
        result = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True, text=True, timeout=120,
        )
        return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _find_user_homes(root: str) -> list:
    """Discover macOS/Linux user home directories inside a UAC output tree.

    Searches for /Users/<name>/ (macOS) and /home/<name>/ (Linux) patterns
    that contain recognizable home directory contents.
    """
    homes = []
    skip_names = {"Shared", ".localized", "All Users", "Default", "Default User", "Public"}

    for marker in ("Users", "home"):
        for dirpath, dirnames, _filenames in os.walk(root):
            if os.path.basename(dirpath) == marker:
                for name in sorted(dirnames):
                    if name in skip_names or name.startswith("."):
                        continue
                    candidate = os.path.join(dirpath, name)
                    if not os.path.isdir(candidate):
                        continue
                    homes.append((name, candidate))
                dirnames.clear()

    # Deduplicate by resolved path
    seen = set()
    unique = []
    for name, path in homes:
        real = os.path.realpath(path)
        if real not in seen:
            seen.add(real)
            unique.append((name, path))
    return unique


def _cmd_ingest(args: argparse.Namespace) -> None:
    """Ingest UAC output or extracted evidence — auto-discovers all user accounts."""
    from collectors import get_all_collectors, get_detected_collectors
    from schema import CollectionRun
    from datetime import datetime, timezone
    import tarfile
    import tempfile

    # Resolve input path
    input_path = args.path
    if not input_path:
        input_path = _pick_folder_dialog()
        if not input_path:
            print("No folder selected.")
            return

    input_path = os.path.abspath(input_path)

    if not os.path.exists(input_path):
        print("ERROR: Path does not exist: {}".format(input_path))
        sys.exit(1)

    # Handle tar.gz extraction
    cleanup_tmp = None
    if os.path.isfile(input_path) and (
        input_path.endswith(".tar.gz") or input_path.endswith(".tgz")
    ):
        print("Extracting {}...".format(os.path.basename(input_path)))
        cleanup_tmp = tempfile.mkdtemp(prefix="aift_ingest_")
        try:
            with tarfile.open(input_path, "r:gz") as tf:
                tf.extractall(cleanup_tmp, filter="data")
        except (tarfile.TarError, OSError) as exc:
            print("ERROR: Failed to extract: {}".format(exc))
            sys.exit(1)
        input_path = cleanup_tmp
        print("Extracted to {}".format(input_path))

    if not os.path.isdir(input_path):
        print("ERROR: Not a directory: {}".format(input_path))
        sys.exit(1)

    # Discover user home directories
    print("Scanning for user accounts in {}...".format(input_path))
    user_homes = _find_user_homes(input_path)

    if not user_homes:
        print("No user home directories found.")
        print("Expected structure: .../Users/<username>/ or .../home/<username>/")
        if cleanup_tmp:
            import shutil
            shutil.rmtree(cleanup_tmp, ignore_errors=True)
        return

    print("Found {} user account(s):".format(len(user_homes)))
    for name, path in user_homes:
        print("  {} -> {}".format(name, path))
    print()

    # Dry-run: just show what was found
    if args.dry_run:
        for username, home_path in user_homes:
            print("--- {} ---".format(username))
            config.rebase_home(home_path)
            detected = get_detected_collectors()
            if detected:
                for c in detected:
                    print("  [detected] {}".format(c.name))
            else:
                print("  (no collectors detected)")
        if cleanup_tmp:
            import shutil
            shutil.rmtree(cleanup_tmp, ignore_errors=True)
        return

    # Process each user
    grand_total = 0
    all_errors = []
    all_collector_names = []

    for username, home_path in user_homes:
        print("=== Processing user: {} ===".format(username))
        config.rebase_home(home_path)

        detected = get_detected_collectors()
        if not detected:
            print("  No collectors detected for {}".format(username))
            continue

        print("  {} collector(s) detected".format(len(detected)))
        user_artifacts = []

        for collector in detected:
            if collector.name not in all_collector_names:
                all_collector_names.append(collector.name)
            try:
                artifacts = collector.collect()
                user_artifacts.extend(artifacts)
                if artifacts:
                    print("  {} - {} artifacts".format(collector.name, len(artifacts)))
            except (OSError, IOError, ValueError, TypeError, KeyError,
                    AttributeError, sqlite3.Error, json.JSONDecodeError) as exc:
                err_msg = "{}/{}: {}".format(username, collector.name, exc)
                all_errors.append(err_msg)
                print("  {} - ERROR: {}".format(collector.name, exc))
                if args.verbose:
                    logger.exception("Collector %s failed for %s", collector.name, username)

        if user_artifacts:
            count = db.insert_artifacts_batch(user_artifacts)
            print("  -> {} artifacts ingested for {}".format(count, username))
            grand_total += count
        print()

    # Record the run
    run = CollectionRun(
        end_time=datetime.now(timezone.utc).isoformat(),
        collectors_run=json.dumps(all_collector_names),
        total_artifacts=grand_total,
        errors=json.dumps(all_errors) if all_errors else None,
    )
    db.insert_run(run)

    print("=== Ingest complete ===")
    print("Users processed: {}".format(len(user_homes)))
    print("Total artifacts: {}".format(grand_total))

    if all_errors:
        print("Errors:")
        for e in all_errors:
            print("  - {}".format(e))

    if cleanup_tmp:
        import shutil
        shutil.rmtree(cleanup_tmp, ignore_errors=True)
        print("Cleaned up temp directory.")


def _cmd_browse(args: argparse.Namespace) -> None:
    """Browse artifacts with optional filters."""
    capped_limit = min(args.limit, 100000)
    artifacts = db.query_artifacts(
        source_tool=args.source,
        artifact_type=args.type,
        limit=capped_limit,
    )
    if not artifacts:
        print("No artifacts found.")
        return

    print("{:<20s} {:<16s} {:<16s} {:<18s} {}".format(
        "Timestamp", "Source", "Type", "Model", "Preview"
    ))
    print("-" * 100)
    for a in artifacts:
        print("{:<20s} {:<16s} {:<16s} {:<18s} {}".format(
            (a.timestamp or "")[:19],
            a.source_tool,
            a.artifact_type,
            a.model_identified or "",
            (a.content_preview or "")[:40],
        ))


def _cmd_stats(args: argparse.Namespace) -> None:
    """Show summary statistics."""
    stats = db.get_stats()
    print("=== {} Statistics ===".format(APP_NAME))
    print("Total artifacts:  {}".format(stats["total_artifacts"]))
    print("Collection runs:  {}".format(stats["collection_runs"]))
    print("Token estimate:   {}".format(stats["total_token_estimate"]))

    date_min, date_max = stats["date_range"]
    print("Date range:       {} to {}".format(date_min or "N/A", date_max or "N/A"))

    if stats["by_source"]:
        print("\nSource distribution:")
        for source, count in stats["by_source"]:
            print("  {:<30s} {:>6d}".format(source, count))

    if stats["by_model"]:
        print("\nModel usage:")
        for model, count in stats["by_model"]:
            print("  {:<30s} {:>6d}".format(model or "(unknown)", count))


def _cmd_search(args: argparse.Namespace) -> None:
    """Search artifacts."""
    results = db.search_artifacts(args.query)
    if not results:
        print("No results for '{}'.".format(args.query))
        return

    print("Found {} result(s):".format(len(results)))
    print("{:<20s} {:<16s} {:<16s} {}".format(
        "Timestamp", "Source", "Type", "Preview"
    ))
    print("-" * 80)
    for a in results:
        print("{:<20s} {:<16s} {:<16s} {}".format(
            (a.timestamp or "")[:19],
            a.source_tool,
            a.artifact_type,
            (a.content_preview or a.file_path or "")[:40],
        ))


def _cmd_export(args: argparse.Namespace) -> None:
    """Export artifacts."""
    from analyzers.export import export_csv, export_json, export_jsonl, export_report

    fmt = args.format
    output = args.output

    exporters = {
        "csv": export_csv,
        "json": export_json,
        "jsonl": export_jsonl,
        "report": export_report,
    }

    exporter = exporters.get(fmt)
    if exporter is None:
        print("Unsupported format: {}. Choose from csv, json, jsonl, report.".format(fmt))
        sys.exit(1)

    result_path = exporter(output)
    print("Exported to {}".format(result_path))


def _cmd_timeline(args: argparse.Namespace) -> None:
    """Show timeline."""
    artifacts = db.get_timeline(
        start=args.start,
        end=args.end,
        source_tool=args.source,
    )
    if not artifacts:
        print("No timestamped artifacts found.")
        return

    current_day = None
    for a in artifacts:
        day = (a.timestamp or "")[:10]
        if day != current_day:
            current_day = day
            print("\n=== {} ===".format(day))
        time_part = (a.timestamp or "")[11:19]
        print("  {} [{:<14s}] {:<16s} {}".format(
            time_part,
            a.source_tool,
            a.artifact_type,
            (a.content_preview or "")[:50],
        ))


# ------------------------------------------------------------------
# Argument parser
# ------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="aift",
        description="{} v{}".format(APP_NAME, VERSION),
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--version", action="version",
        version="{} {}".format(APP_NAME, VERSION),
    )

    subparsers = parser.add_subparsers(dest="command")

    # collect
    sp_collect = subparsers.add_parser("collect", help="Run artifact collection")
    sp_collect.add_argument(
        "--dry-run", action="store_true",
        help="Detect collectors without collecting",
    )
    sp_collect.add_argument(
        "--target-home", default=None, metavar="PATH",
        help="Path to collected home directory for offline/UAC analysis "
             "(e.g. /path/to/uac_output/Users/johndoe)",
    )

    # ingest
    sp_ingest = subparsers.add_parser(
        "ingest",
        help="Ingest UAC output or extracted evidence (auto-discovers all users)",
    )
    sp_ingest.add_argument(
        "path", nargs="?", default=None,
        help="Path to UAC output directory or .tar.gz (opens folder picker if omitted)",
    )
    sp_ingest.add_argument(
        "--dry-run", action="store_true",
        help="Show discovered users and detected collectors without ingesting",
    )

    # browse
    sp_browse = subparsers.add_parser("browse", help="Browse collected artifacts")
    sp_browse.add_argument("--source", default=None, help="Filter by source tool")
    sp_browse.add_argument("--type", default=None, help="Filter by artifact type")
    sp_browse.add_argument("--limit", type=int, default=50,
                           help="Max results (capped at 100000)")

    # stats
    subparsers.add_parser("stats", help="Show summary statistics")

    # search
    sp_search = subparsers.add_parser("search", help="Search artifacts")
    sp_search.add_argument("query", help="Search query string")

    # export
    sp_export = subparsers.add_parser("export", help="Export artifacts")
    sp_export.add_argument(
        "format", choices=["csv", "json", "jsonl", "report"],
        help="Export format",
    )
    sp_export.add_argument("output", help="Output file path")

    # timeline
    sp_timeline = subparsers.add_parser("timeline", help="Show artifact timeline")
    sp_timeline.add_argument("--start", default=None, help="Start date (ISO)")
    sp_timeline.add_argument("--end", default=None, help="End date (ISO)")
    sp_timeline.add_argument("--source", default=None, help="Filter by source tool")

    return parser


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

_COMMAND_MAP = {
    "collect": _cmd_collect,
    "ingest": _cmd_ingest,
    "browse": _cmd_browse,
    "stats": _cmd_stats,
    "search": _cmd_search,
    "export": _cmd_export,
    "timeline": _cmd_timeline,
}


def main() -> None:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    # Configure logging
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

    # Ensure the database exists
    db.ensure_db()

    # Dispatch to subcommand or interactive mode
    if args.command is None:
        # No subcommand: launch interactive mode (requires rich)
        try:
            from ui.terminal import interactive_menu
            interactive_menu()
        except ImportError:
            print("Interactive mode requires the 'rich' package.")
            print("Install it with: pip install rich")
            print("Or use a subcommand: aift collect | ingest | browse | stats | search | export | timeline")
            sys.exit(1)
    else:
        handler = _COMMAND_MAP.get(args.command)
        if handler:
            handler(args)
        else:
            parser.print_help()


if __name__ == "__main__":
    main()
