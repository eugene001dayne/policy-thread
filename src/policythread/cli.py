"""The policythread command (decision 0008)."""

import argparse
import json
import re
import sqlite3
import sys

from policythread.audit import verify_database
from policythread.paths import data_dir
from policythread.store import StoreError, open_for_reading

OK, PROBLEM, COULD_NOT_RUN = 0, 1, 2


def _record_hash_argument(value):
    value = value.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("a head hash is 64 hex characters")
    return value


def _parser():
    parser = argparse.ArgumentParser(prog="policythread")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="check the stored chain")
    head = commands.add_parser("head", help="print the head hash to save elsewhere")
    for command in (verify, head):
        command.add_argument("--data", help="data folder (default: your own)")
    verify.add_argument(
        "--head", type=_record_hash_argument, help="a head hash you saved earlier"
    )
    verify.add_argument(
        "--key-id",
        action="append",
        default=[],
        help="a key identifier you expect; repeat for several",
    )
    verify.add_argument("--json", action="store_true", help="print the full report")
    return parser


def _failed(report):
    return not report["ok"] or report["anchor"] == "not_found"


def _describe(report):
    lines = []
    problem = report["problem"]
    intact = 0 if report["intact_through"] is None else report["intact_through"] + 1
    if problem:
        lines.append(f"PROBLEM at record {problem['position']}: {problem['reason']}")
        lines.append(f"records intact before it: {intact}")
    if report["anchor"] == "not_found":
        lines.append("PROBLEM: the saved head was not found.")
        lines.append("History was changed or cut, or this is another database.")
    if not _failed(report):
        if report["records_total"] == 0:
            return "Nothing to verify: the chain is empty."
        lines.append(f"OK: {intact} records intact")
        lines.append(f"head: {report['head']['record_hash']}")
        lines.extend(f"signed by: {kid}" for kid in report["signers"])
        if report["anchor"] == "not_given":
            lines.append("Not checked against a saved head (--head),")
            lines.append("so records removed from the end would not show.")
        if not report["key_pinned"]:
            lines.append("Not checked against a key you know (--key-id),")
            lines.append("so a history rewritten with another key would not show.")
    return "\n".join(lines)


def main(argv=None):
    arguments = _parser().parse_args(argv)
    try:
        folder = arguments.data or data_dir()
        connection = open_for_reading(folder)
        try:
            report = verify_database(
                connection,
                saved_head=getattr(arguments, "head", None),
                trusted_kids=getattr(arguments, "key_id", ()),
            )
        finally:
            connection.close()
    except (StoreError, sqlite3.Error, OSError, ValueError) as error:
        print(f"could not run: {error}", file=sys.stderr)
        return COULD_NOT_RUN

    if arguments.command == "verify":
        print(json.dumps(report, indent=2) if arguments.json else _describe(report))
    elif _failed(report) or report["head"] is None:
        print(_describe(report), file=sys.stderr)
        print("No head to save.", file=sys.stderr)
        return PROBLEM
    else:
        print(f"head: {report['head']['record_hash']}")
        for kid in report["signers"]:
            print(f"key id: {kid}")
        print("Save these somewhere this computer cannot change.")
    return PROBLEM if _failed(report) else OK
