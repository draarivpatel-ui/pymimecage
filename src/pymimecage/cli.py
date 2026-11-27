"""Command-line interface for pymimecage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .constants import VERSION
from .content_type import audit_content_type
from .disposition import audit_content_disposition, build_content_disposition
from .errors import ERROR_CODES, MimeCageError
from .model import plainify
from .policy import get_policy
from .sniff import sniff_bytes
from .upload import audit_upload
from ._util import neutralize_object, neutralize_terminal

_CLI_INPUT_CAP = 64 * 1024 * 1024


def _read_input(path_text: Optional[str], max_bytes: int) -> bytes:
    limit = max(1, min(int(max_bytes), _CLI_INPUT_CAP))
    if path_text in (None, "-"):
        data = sys.stdin.buffer.read(limit + 1)
    else:
        with open(Path(path_text), "rb") as handle:
            data = handle.read(limit + 1)
    if len(data) > limit:
        raise MimeCageError(ERROR_CODES["INPUT_TOO_LARGE"], "input exceeds the bounded CLI read cap", {"max_bytes": limit})
    return data


def _json_print(value: object) -> None:
    print(json.dumps(neutralize_object(plainify(value)), ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def _print_error(error: object, use_json: bool) -> None:
    if isinstance(error, MimeCageError):
        payload = error.to_dict()
    else:
        payload = {"name": type(error).__name__, "code": ERROR_CODES["CLI_USAGE"], "message": str(error), "detail": None}
    if use_json:
        _json_print(payload)
    else:
        print(neutralize_terminal(payload["code"] + ": " + str(payload["message"])), file=sys.stderr)


def _print_sniff(result, use_json: bool) -> None:
    if use_json:
        _json_print(result)
        return
    print("recognized=" + ("true" if result.recognized else "false"))
    print("type=" + neutralize_terminal(result.type))
    print("mime=" + neutralize_terminal(result.mime))
    print("family=" + neutralize_terminal(result.family))
    print("size=" + str(result.size))
    print("polyglot=" + ("true" if result.polyglot.detected else "false"))
    for item in result.polyglot.findings:
        print("polyglot_finding=" + neutralize_terminal(item.type + "@" + str(item.offset) + ":" + item.region))


def _print_audit(result, use_json: bool) -> None:
    if use_json:
        _json_print(result)
        return
    print("ok=" + ("true" if result.ok else "false"))
    print("operation=" + neutralize_terminal(result.operation))
    print("policy=" + neutralize_terminal(result.policy))
    for item in result.findings:
        suffix = "" if item.offset is None else "@" + str(item.offset)
        print("finding=" + neutralize_terminal(item.code + suffix + " " + item.message))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pymimecage", description="MIME, magic-byte, and header security firewall")
    parser.add_argument("--version", action="version", version="pymimecage " + VERSION)
    commands = parser.add_subparsers(dest="command", required=True)

    sniff_parser = commands.add_parser("sniff", help="identify bytes by magic signature")
    sniff_parser.add_argument("file", nargs="?", default="-", help="input file, or stdin when omitted or '-'")
    sniff_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    sniff_parser.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024, help="bounded input cap")

    upload_parser = commands.add_parser("audit-upload", help="audit bytes, Content-Type, and filename together")
    upload_parser.add_argument("file", nargs="?", default="-", help="input file, or stdin when omitted or '-'")
    upload_parser.add_argument("--content-type", default=None, help="claimed Content-Type header value")
    upload_parser.add_argument("--filename", default=None, help="claimed upload filename")
    upload_parser.add_argument("--policy", default="strict", help="policy preset: strict, avatar, document, or download")
    upload_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    content_type_parser = commands.add_parser("audit-content-type", help="audit a Content-Type header value")
    content_type_parser.add_argument("value", help="Content-Type header value")
    content_type_parser.add_argument("--policy", default="strict", help="policy preset")
    content_type_parser.add_argument("--nosniff", action="store_true", help="declare that X-Content-Type-Options: nosniff is present")
    content_type_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    disposition_parser = commands.add_parser("audit-disposition", help="audit a Content-Disposition header value")
    disposition_parser.add_argument("value", help="Content-Disposition header value")
    disposition_parser.add_argument("--policy", default="download", help="policy preset")
    disposition_parser.add_argument("--content-type", default=None, help="content type being served")
    disposition_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    safe_parser = commands.add_parser("safe-disposition", help="build a safe Content-Disposition header")
    safe_parser.add_argument("--filename", required=True, help="download filename to sanitize")
    safe_parser.add_argument("--type", choices=("attachment", "inline"), default="attachment", help="disposition type")
    safe_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    use_json = bool(getattr(args, "json", False))
    try:
        if args.command == "sniff":
            if type(args.max_bytes) is not int or args.max_bytes < 1 or args.max_bytes > _CLI_INPUT_CAP:
                raise MimeCageError(ERROR_CODES["CLI_USAGE"], "max-bytes must be an integer within the CLI input cap")
            data = _read_input(args.file, args.max_bytes)
            result = sniff_bytes(data, max_bytes=args.max_bytes)
            _print_sniff(result, use_json)
            return 0 if result.recognized and not result.polyglot.detected else 1

        if args.command == "audit-upload":
            policy = get_policy(args.policy)
            data = _read_input(args.file, policy.max_bytes)
            result = audit_upload(data, content_type=args.content_type, filename=args.filename, policy=policy)
            _print_audit(result, use_json)
            return 0 if result.ok else 1

        if args.command == "audit-content-type":
            policy = get_policy(args.policy)
            result = audit_content_type(args.value, policy=policy, nosniff=args.nosniff)
            _print_audit(result, use_json)
            return 0 if result.ok else 1

        if args.command == "audit-disposition":
            policy = get_policy(args.policy)
            result = audit_content_disposition(args.value, policy=policy, content_type=args.content_type)
            _print_audit(result, use_json)
            return 0 if result.ok else 1

        if args.command == "safe-disposition":
            header = build_content_disposition(args.filename, args.type)
            if use_json:
                _json_print({"content_disposition": header})
            else:
                print(neutralize_terminal(header))
            return 0
    except (MimeCageError, OSError, ValueError) as error:
        _print_error(error, use_json)
        return 2
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
