#!/usr/bin/env python3
# ------------------------------------------------------------------
# Recursive-IR helper script
# Copyright (c) 2026 Mark Jayson Alvarez
# Licensed under the Recursive-IR License
# ------------------------------------------------------------------
"""
DFIR-friendly IIS W3C access and HTTP.sys HTTPERR log -> JSONL converter.

Usage (fits dfir-ingest-parse {in} {out}):
  dfir_iis.py <infile> <outfile>

Reads the active #Fields: declaration, including changes within a file.
W3C/HTTPERR timestamps are UTC. Values are not URL-decoded.
Malformed data lines are preserved with parse_ok=false and raw.
Legacy IIS/NCSA logs and application-specific error logs are not supported.
"""

import argparse
import codecs
import json
import os
import sys
from datetime import datetime, timezone

# Stable normalized fields shared with dfir_nginx.py where applicable.
# Unknown/custom fields are preserved as a list of name/value objects,
# avoiding dynamic OpenSearch field names from arbitrary W3C extensions.
FIELD_MAP = {
    "date": "date",
    "time": "time",
    "c-ip": "remote_addr",
    "c-port": "remote_port",
    "cs-username": "remote_user",
    "s-ip": "server_addr",
    "s-port": "server_port",
    "s-computername": "server_name",
    "s-sitename": "site_name",
    "s-siteid": "site_id",
    "s-site-id": "site_id",
    "cs-method": "request_method",
    "cs-uri-stem": "uri_stem",
    "cs-uri-query": "uri_query",
    "cs-uri": "request_uri",
    "cs-version": "request_protocol",
    "cs-host": "host",
    "cs(user-agent)": "http_user_agent",
    "cs(referer)": "http_referer",
    "cs(cookie)": "http_cookie",
    "sc-status": "status",
    "sc-substatus": "substatus",
    "sc-win32-status": "win32_status",
    "sc-bytes": "bytes_sent",
    "cs-bytes": "bytes_received",
    "time-taken": "time_taken_ms",
    "s-reason": "error_reason",
    "s-queuename": "queue_name",
}

NUMERIC_FIELDS = {
    "remote_port", "server_port", "site_id", "status", "substatus",
    "win32_status", "bytes_sent", "bytes_received", "time_taken_ms",
}


def _null_if_dash(value):
    return None if value == "-" else value


def _parse_timestamp(date_s, time_s):
    if not date_s or not time_s:
        raise ValueError("missing date or time")
    return datetime.strptime(
        f"{date_s} {time_s}", "%Y-%m-%d %H:%M:%S"
    ).replace(tzinfo=timezone.utc).isoformat()


def _detect_mode(fields, infile, software=""):
    names = {name.lower() for name in fields}
    if {"s-reason", "s-queuename"} & names or "http api" in software.lower():
        return "error"
    if {"cs-uri-stem", "cs-uri-query", "sc-substatus", "sc-win32-status"} & names:
        return "access"
    return "error" if "httperr" in os.path.basename(infile).lower() else "access"


def _base_record(mode, line_number):
    return {
        "parse_ok": True,
        "log_type": "iis_error" if mode == "error" else "iis_access",
        "log_format": "httperr" if mode == "error" else "w3c",
        "line_number": line_number,
    }


def _failed_record(mode, line_number, raw, reason):
    obj = _base_record(mode, line_number)
    obj.update(parse_ok=False, raw=raw, parse_error=reason)
    return obj


def parse_line(raw, fields, mode, line_number):
    if not fields:
        return _failed_record(mode, line_number, raw, "missing_fields_header")

    # W3C uses literal ASCII spaces between fields. Unicode whitespace
    # such as U+2028 can be part of a logged request URI, not a delimiter.
    values = raw.split(" ")
    if len(values) != len(fields):
        return _failed_record(
            mode, line_number, raw,
            f"field_count_mismatch: expected {len(fields)}, got {len(values)}",
        )

    obj = _base_record(mode, line_number)
    custom = []
    errors = []

    for name, value in zip(fields, values):
        value = _null_if_dash(value)
        key = FIELD_MAP.get(name.lower())
        if key is None or key in obj:
            custom.append({"name": name, "value": value})
            continue
        if key in NUMERIC_FIELDS and value is not None:
            try:
                if not value.isascii() or not value.isdecimal():
                    raise ValueError("not an unsigned decimal")
                value = int(value)
                if value > 9223372036854775807:
                    raise ValueError("out of signed 64-bit range")
            except ValueError:
                errors.append(f"invalid_numeric_field: {name}")
                value = None
        obj[key] = value

    if custom:
        obj["custom_fields"] = custom

    try:
        obj["timestamp"] = _parse_timestamp(obj.get("date"), obj.get("time"))
    except ValueError:
        obj["timestamp"] = None
        errors.append("invalid_or_missing_timestamp")

    # Match Nginx request_path semantics (URI including query string).
    # Preserve the logged stem/query separately and do not decode escaping.
    target = obj.get("request_uri")
    if target is None:
        target = obj.get("uri_stem")
        query = obj.get("uri_query")
        if target is not None and query is not None:
            target += "?" + query
    obj["request_path"] = target

    method = obj.get("request_method")
    proto = obj.get("request_protocol")
    obj["request"] = " ".join(
        part for part in (method, target, proto) if part is not None
    ) if method and target else None

    if errors:
        obj.update(parse_ok=False, raw=raw, parse_error="; ".join(errors))
    else:
        obj["parse_confidence"] = "httperr_fields" if mode == "error" else "w3c_fields"
    return obj


def _input_encoding(path):
    with open(path, "rb") as f:
        prefix = f.read(4)
    if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf-32"
    if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return "utf-8-sig"


def main():
    ap = argparse.ArgumentParser(
        description="Convert IIS W3C access/HTTPERR logs to JSONL."
    )
    ap.add_argument("infile", help="Input log file path")
    ap.add_argument("outfile", help="Output JSONL file path")
    ap.add_argument("--include-raw", action="store_true",
                    help="Include raw line for parse_ok=true records as well")
    mode_group = ap.add_mutually_exclusive_group()
    mode_group.add_argument("--force-access", action="store_true",
                            help="Force IIS access log classification")
    mode_group.add_argument("--force-error", action="store_true",
                            help="Force HTTPERR log classification")
    ap.add_argument("--encoding", help="Override input text encoding")
    args = ap.parse_args()

    try:
        if os.path.realpath(args.infile) == os.path.realpath(args.outfile) or (
            os.path.exists(args.outfile)
            and os.path.samefile(args.infile, args.outfile)
        ):
            print("ERROR: infile and outfile must be different files", file=sys.stderr)
            return 2
        encoding = args.encoding or _input_encoding(args.infile)
        forced = "access" if args.force_access else "error" if args.force_error else None
        fields = []
        software = ""
        mode = forced or _detect_mode(fields, args.infile)
        modes_seen = set()
        n = bad = skipped = headers = 0

        with open(args.infile, "r", encoding=encoding, errors="replace") as fin:
            with open(args.outfile, "w", encoding="utf-8") as fout:
                for line_number, line in enumerate(fin, 1):
                    raw = line.rstrip("\r\n")
                    s = raw.strip()
                    if not s:
                        skipped += 1
                        continue
                    if s.lower().startswith("#software:"):
                        software = s.split(":", 1)[1].strip()
                        mode = forced or _detect_mode(fields, args.infile, software)
                        skipped += 1
                        continue
                    if s.lower().startswith("#fields:"):
                        declared = s.split(":", 1)[1].split()
                        if declared and len({f.lower() for f in declared}) == len(declared):
                            fields = declared
                            mode = forced or _detect_mode(fields, args.infile, software)
                            skipped += 1
                            headers += 1
                            continue
                        # Never reuse a stale schema after an invalid declaration.
                        fields = []
                        obj = _failed_record(mode, line_number, raw,
                                             "invalid_fields_header")
                    elif s.startswith("#"):
                        skipped += 1
                        continue
                    else:
                        obj = parse_line(raw, fields, mode, line_number)

                    n += 1
                    modes_seen.add(mode)
                    if not obj["parse_ok"]:
                        bad += 1
                    elif args.include_raw:
                        obj["raw"] = raw
                    # Keep JSONL safe even for readers that split on Unicode
                    # line separators. JSON escapes preserve the decoded values.
                    fout.write(json.dumps(obj, ensure_ascii=True) + "\n")
    except (OSError, LookupError, UnicodeError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    summary_mode = "mixed" if len(modes_seen) > 1 else next(iter(modes_seen), mode)
    print(f"iis_to_jsonl: mode={summary_mode} lines={n} bad={bad} "
          f"skipped={skipped} headers={headers}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
