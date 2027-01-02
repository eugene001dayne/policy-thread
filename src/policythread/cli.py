"""The policythread command (decisions 0008, 0009 and 0011)."""

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

import waitress

from policythread.audit import verify_database
from policythread.engine import check_exchange
from policythread.judge import judge_from_env
from policythread.keystore import KeyFileError, load_or_create_key
from policythread.paths import data_dir
from policythread.rulebook import (
    add_rule,
    list_rules,
    restore_rule,
    retire_rule,
    update_rule,
)
from policythread.server import (
    MAX_BODY_BYTES,
    TOKEN_FILE,
    create_app,
    load_or_create_token,
)
from policythread.store import (
    DATABASE_FILE,
    StoreError,
    open_database,
    open_for_reading,
)

OK, PROBLEM, COULD_NOT_RUN = 0, 1, 2
_TAKE_A_VALUE = ("--data", "--head", "--key-id", "--input", "--output", "--port")


def _join_values(words):
    """Write "--option value" as "--option=value".

    argparse takes a value that starts with "-" for an option, and key
    identifiers and AI answers can start with "-".
    """
    words = iter(words)
    joined = []
    for word in words:
        value = next(words, None) if word in _TAKE_A_VALUE else None
        joined.append(word if value is None else f"{word}={value}")
    return joined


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

    rules = commands.add_parser("rules", help="manage the rules")
    actions = rules.add_subparsers(dest="action", required=True)
    for name, argument, text in (
        ("add", "file", "save a new rule from a JSON file"),
        ("update", "file", "save new wording from a JSON file"),
        ("retire", "rule_id", "stop checking a rule"),
        ("restore", "rule_id", "check a retired rule again"),
        ("list", None, "show the rules"),
    ):
        action = actions.add_parser(name, help=text)
        if argument:
            action.add_argument(argument)
        action.add_argument("--data", help="data folder (default: your own)")

    check = commands.add_parser("check", help="check one exchange")
    check.add_argument("--input", required=True, help="what was asked")
    check.add_argument("--output", required=True, help="what the AI answered")
    check.add_argument("--data", help="data folder (default: your own)")
    check.add_argument("--json", action="store_true", help="print the result as JSON")

    serve = commands.add_parser("serve", help="serve over HTTP on this computer")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--data", help="data folder (default: your own)")
    serve.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="also answer to this Host name, e.g. host.docker.internal",
    )
    return parser


def _serve(arguments, folder):
    folder = Path(folder).resolve()
    judge = judge_from_env()  # a setup mistake stops the start
    app = create_app(
        folder, load_or_create_token(folder), judge, arguments.allow_host
    )
    print(f"serving on http://127.0.0.1:{arguments.port}  (Ctrl+C stops it)")
    print(f"token file: {folder / TOKEN_FILE}")
    named = f"{judge.provider} {judge.model}" if judge else "not set up"
    print(f"judge: {named}", flush=True)
    waitress.serve(
        app,
        host="127.0.0.1",
        port=arguments.port,
        threads=8,
        max_request_body_size=MAX_BODY_BYTES + 1,
        ident="policythread",
    )
    return OK


def _open_existing(folder):
    if not (Path(folder) / DATABASE_FILE).is_file():
        raise StoreError(f"there is no database in {folder}; add a rule first")
    return open_database(folder)


def _read_rule(path):
    # utf-8-sig also reads files that start with a byte order mark.
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _rules(arguments, folder):
    if arguments.action == "list":
        connection = open_for_reading(folder)
    elif arguments.action == "add":
        rule = _read_rule(arguments.file)  # fail before creating anything
        connection = open_database(folder)
    else:
        connection = _open_existing(folder)
    try:
        if arguments.action == "list":
            for rule in list_rules(connection):
                state = "active" if rule["active"] else "retired"
                print(
                    f"{rule['rule_id']}  v{rule['rule_version']}  {state}  "
                    f"{rule['condition']['type']} -> {rule['on_violation']}  "
                    f"{rule['name']}"
                )
            return OK
        if arguments.action == "add":
            version = add_rule(connection, rule)
            rule_id = rule["rule_id"]
        elif arguments.action == "update":
            rule = _read_rule(arguments.file)
            version = update_rule(connection, rule)
            rule_id = rule["rule_id"]
        else:
            change = retire_rule if arguments.action == "retire" else restore_rule
            rule_id = arguments.rule_id
            version = change(connection, rule_id)
        print(f"saved {rule_id} version {version}")
        return OK
    finally:
        connection.close()


def _check(arguments, folder):
    judge = judge_from_env()  # a setup mistake stops here, before anything
    connection = _open_existing(folder)
    try:
        outcome = check_exchange(
            connection,
            load_or_create_key(folder),
            input_text=arguments.input,
            output_text=arguments.output,
            judge=judge,
        )
    finally:
        connection.close()
    if arguments.json:
        print(json.dumps(outcome, indent=2))
    else:
        for result in outcome["results"]:
            line = f"{result['rule_id']}: {result['result']} -> {result['action']}"
            if result["reason"]:
                line += f"  ({result['reason']})"
            print(line)
        print(f"overall: {outcome['action']}")
    return PROBLEM if outcome["action"] == "block" else OK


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
        lines.append(f"OK: {intact} record{'' if intact == 1 else 's'} intact")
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
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # never fail on an unusual character
            stream.reconfigure(errors="backslashreplace")
    words = sys.argv[1:] if argv is None else argv
    arguments = _parser().parse_args(_join_values(words))
    try:
        folder = arguments.data or data_dir()
        if arguments.command == "rules":
            return _rules(arguments, folder)
        if arguments.command == "check":
            return _check(arguments, folder)
        if arguments.command == "serve":
            return _serve(arguments, folder)
        connection = open_for_reading(folder)
        try:
            report = verify_database(
                connection,
                saved_head=getattr(arguments, "head", None),
                trusted_kids=getattr(arguments, "key_id", ()),
            )
        finally:
            connection.close()
    except (StoreError, KeyFileError, sqlite3.Error, OSError, ValueError) as error:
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
