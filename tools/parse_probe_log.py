#!/usr/bin/env python3
"""Summarize Galberik sandbox-probe beacons from a host.py log.

Usage:
    python3 tools/parse_probe_log.py host.log
    python3 tools/parse_probe_log.py host.log --run 2

The parser groups beacons by BOOT and prints POC_RESULT, POC_OUT and
POC_ERRNO for each run. It is read-only and does not touch the console.
"""

import argparse
import re
import sys

BEACON_RE = re.compile(r"\[LOG\] beacon (\S+) ?(.*)")

# FreeBSD/Orbis errno values. The common ones match Linux, but ENOSYS and
# several socket errors do not, so keep an explicit table.
FREEBSD_ERRNO = {
    1: "EPERM",
    2: "ENOENT",
    3: "ESRCH",
    4: "EINTR",
    5: "EIO",
    6: "ENXIO",
    7: "E2BIG",
    8: "ENOEXEC",
    9: "EBADF",
    10: "ECHILD",
    11: "EDEADLK",
    12: "ENOMEM",
    13: "EACCES",
    14: "EFAULT",
    15: "ENOTBLK",
    16: "EBUSY",
    17: "EEXIST",
    18: "EXDEV",
    19: "ENODEV",
    20: "ENOTDIR",
    21: "EISDIR",
    22: "EINVAL",
    23: "ENFILE",
    24: "EMFILE",
    25: "ENOTTY",
    26: "ETXTBSY",
    27: "EFBIG",
    28: "ENOSPC",
    29: "ESPIPE",
    30: "EROFS",
    31: "EMLINK",
    32: "EPIPE",
    33: "EDOM",
    34: "ERANGE",
    35: "EAGAIN",
    36: "EINPROGRESS",
    37: "EALREADY",
    38: "ENOTSOCK",
    39: "EDESTADDRREQ",
    40: "EMSGSIZE",
    41: "EPROTOTYPE",
    42: "ENOPROTOOPT",
    43: "EPROTONOSUPPORT",
    44: "ESOCKTNOSUPPORT",
    45: "EOPNOTSUPP",
    46: "EPFNOSUPPORT",
    47: "EAFNOSUPPORT",
    48: "EADDRINUSE",
    49: "EADDRNOTAVAIL",
    50: "ENETDOWN",
    51: "ENETUNREACH",
    52: "ENETRESET",
    53: "ECONNABORTED",
    54: "ECONNRESET",
    55: "ENOBUFS",
    56: "EISCONN",
    57: "ENOTCONN",
    58: "ESHUTDOWN",
    59: "ETOOMANYREFS",
    60: "ETIMEDOUT",
    61: "ECONNREFUSED",
    62: "ELOOP",
    63: "ENAMETOOLONG",
    64: "EHOSTDOWN",
    65: "EHOSTUNREACH",
    66: "ENOTEMPTY",
    67: "EPROCLIM",
    68: "EUSERS",
    69: "EDQUOT",
    70: "ESTALE",
    71: "EREMOTE",
    72: "EBADRPC",
    73: "ERPCMISMATCH",
    74: "EPROGUNAVAIL",
    75: "EPROGMISMATCH",
    76: "EPROCUNAVAIL",
    77: "ENOLCK",
    78: "ENOSYS",
    79: "EFTYPE",
    80: "EAUTH",
    81: "ENEEDAUTH",
    82: "EIDRM",
    83: "ENOMSG",
    84: "EOVERFLOW",
    85: "ECANCELED",
    86: "EILSEQ",
    87: "ENOATTR",
    88: "EDOOFUS",
    89: "EBADMSG",
    90: "EMULTIHOP",
    91: "ENOLINK",
    92: "EPROTO",
    93: "ENOTCAPABLE",
}


def parse_fields(data):
    fields = {}
    for part in data.split("|"):
        if "=" in part:
            key, value = part.split("=", 1)
            fields[key] = value
    return fields


def result_tag_ret(result):
    """Support both the new tag/ret format and the legacy name=value format."""
    if "tag" in result or "ret" in result:
        return result.get("tag", ""), result.get("ret", "")
    if len(result) == 1:
        key, value = next(iter(result.items()))
        return key, value
    return "", ""


def signed64(value):
    return value - (1 << 64) if value >= (1 << 63) else value


def errno_name(value):
    return FREEBSD_ERRNO.get(value, "?")


def printable(hex_text, limit=32):
    try:
        raw = bytes.fromhex(hex_text)
    except ValueError:
        return ""
    raw = raw[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw)


def parse_runs(path):
    runs = []
    current = None
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = BEACON_RE.search(line)
            if not match:
                continue
            tag, data = match.group(1), match.group(2).strip()
            if tag == "BOOT":
                current = {
                    "boot": data,
                    "prep": None,
                    "results": [],
                    "outputs": [],
                    "errnos": [],
                    "errors": [],
                    "verdict": None,
                }
                runs.append(current)
                continue
            if current is None:
                continue
            if tag == "POC_PREP":
                current["prep"] = data
            elif tag == "POC_PREP_ERR":
                current["prep"] = "ERR " + data
            elif tag in ("POC_ERR", "POC_FINISH_ERR"):
                current["errors"].append(f"{tag}: {data}")
            elif tag == "POC_RESULT":
                current["results"].append(parse_fields(data))
            elif tag == "POC_OUT":
                current["outputs"].append(parse_fields(data))
            elif tag == "POC_ERRNO":
                current["errnos"].append(parse_fields(data))
            elif tag == "VERDICT":
                current["verdict"] = data
    return runs


def print_run(index, run):
    print(f"Run {index}")
    print(f"  BOOT:    {run['boot']}")
    if run["prep"]:
        print(f"  POC_PREP: {run['prep']}")
    print(f"  VERDICT: {run['verdict'] or '(none)'}")
    if run["results"]:
        print("  POC_RESULT:")
        omitted = 0
        for result in run["results"]:
            tag, ret = result_tag_ret(result)
            if tag.startswith("errno_write_"):
                omitted += 1
                continue
            if ret.startswith("0x"):
                raw = int(ret, 16)
                signed = signed64(raw)
                print(f"    {tag:<24} ret={ret}  signed={signed}")
            else:
                print(f"    {tag:<24} ret={ret}")
        if omitted:
            print(f"    ({omitted} errno-write calls omitted)")
    if run["outputs"]:
        print("  POC_OUT:")
        for output in run["outputs"]:
            tag = output.get("tag", "")
            hex_text = output.get("hex", "")
            if hex_text:
                print(f"    {tag:<24} {hex_text}  ascii=\"{printable(hex_text)}\"")
            else:
                print(f"    {tag:<24} {output.get('read', 'no-data')}")
    if run["errnos"]:
        print("  POC_ERRNO:")
        for entry in run["errnos"]:
            tag = entry.get("tag", "")
            value = entry.get("value", "")
            ptr = entry.get("ptr", "")
            if value.isdigit():
                number = int(value)
                label = f"{value} ({errno_name(number)})"
                if tag:
                    print(f"    {tag:<24} errno={label}")
                else:
                    print(f"    {'(last)':<24} errno={label}  ptr={ptr}")
            else:
                print(f"    {tag or '(last)':<24} {entry}")
    if run["errors"]:
        print("  ERRORS:")
        for error in run["errors"]:
            print(f"    {error}")
    print()


def main():
    parser = argparse.ArgumentParser(description="Summarize Galberik probe beacons.")
    parser.add_argument("log", nargs="?", default="host.log", help="host.py log file (default: host.log)")
    parser.add_argument("--run", type=int, help="only print this 1-based run number")
    args = parser.parse_args()

    try:
        runs = parse_runs(args.log)
    except OSError as error:
        print(f"cannot read {args.log}: {error}", file=sys.stderr)
        return 1

    if not runs:
        print(f"no BOOT beacons found in {args.log}", file=sys.stderr)
        return 1

    selected = runs
    if args.run is not None:
        if args.run < 1 or args.run > len(runs):
            print(f"run {args.run} out of range (1..{len(runs)})", file=sys.stderr)
            return 1
        selected = [runs[args.run - 1]]
        start = args.run
    else:
        start = 1

    for offset, run in enumerate(selected):
        print_run(start + offset, run)

    return 0


if __name__ == "__main__":
    sys.exit(main())
