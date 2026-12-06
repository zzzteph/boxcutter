"""dnsx - resolve names (A/AAAA/CNAME), brute-force a domain, and filter wildcard DNS. Port of app:dnsx, extended.

Modes (pick one):
  dnsx sub.example.com                         # resolve ONE name (original behaviour)
  dnsx --list names.txt                        # resolve a FILE of names
  dnsx --domain example.com --wordlist subs.txt  # BRUTE: resolve <word>.example.com for each word
Add --wildcard (with --domain, or a base inferred from the names) to DROP wildcard-DNS false positives.

Throttled by default: --rate names per second. A name that resolves costs 3 queries (A, AAAA, CNAME); one that
does not costs 6, because dnsx asks again when an answer is empty; --wildcard adds more. dnsx itself runs 100
threads with no limit, a burst of thousands of queries a second that floods a home or office network. The process
timeout grows with the number of names so a throttled run is not cut short.

Every name is accounted for: dnsx reports each one's DNS response code. NOERROR resolves, NXDOMAIN does not, and a
name the resolver refused, failed (SERVFAIL) or never answered was NOT checked - a run with such names is an error
(exit 1) whose data holds the names that did resolve and whose ``unchecked`` lists the others, never a quiet "does
not resolve". So is a run that was cut short or crashed. Input lines that cannot be a hostname (blank, comments,
empty labels, labels over 63 characters) are skipped - they cannot resolve. With --wildcard dnsx reports only the
names that survive filtering, so there only names it got no reply for at all are caught (by its own count), and a
run cut short lists nothing."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

from ..core import fsutil, process
from ..core.args import add_common_args
from ..core.envelope import debug_logger, output_result

NAME = "dnsx"
DEFAULT_RATE = 50          # names per second (3 DNS queries each - A, AAAA, CNAME - or 6 for a name that does not resolve)
KIND = "urls"
HELP = ("Resolve names, brute-force a domain (--domain --wordlist), and filter wildcards (--wildcard). "
        "Names the resolver did not answer are reported as unchecked, not as 'does not resolve'.")
# every answer gets a line with its response code; anything else (or no line at all) means the name was not checked
_RCODES = "noerror,nxdomain,servfail,refused,formerr,notimp"


def add_arguments(parser) -> None:
    parser.add_argument("target", nargs="?", help="A single subdomain to resolve (or use --list / --domain+--wordlist)")
    parser.add_argument("--list", dest="listfile", metavar="FILE", help="resolve a file of names (one per line)")
    parser.add_argument("--domain", help="base domain to brute-force (with --wordlist)")
    parser.add_argument("--wordlist", metavar="FILE", help="subdomain wordlist for brute mode (with --domain)")
    parser.add_argument("--wildcard", action="store_true",
                        help="drop wildcard-DNS false positives (uses --domain, else infers the base from the names)")
    parser.add_argument("--resp", action="store_true",
                        help="kept for compatibility; has no effect (dnsx prints no records in the response-code "
                             "mode used to account for every name)")
    parser.add_argument("--rate", type=int, default=DEFAULT_RATE,
                        help=f"names resolved per second, each an A+AAAA+CNAME lookup [{DEFAULT_RATE}]; "
                             "0 = unthrottled (dnsx's 100-thread burst)")
    parser.add_argument("--timeout", type=int, default=120,
                        help="Process timeout in seconds (raised automatically to fit --rate and the name count)")
    add_common_args(parser)


def time_for(names: int, rate: int, timeout: int) -> int:
    """Seconds a run needs: the given timeout, raised to fit `names` at `rate` names/sec with 50% headroom
    (retries, slow resolvers) plus a fixed 30s for start-up and wildcard calibration."""
    if rate and rate > 0:
        return max(timeout, int(names / rate * 1.5) + 30)
    return timeout


def _base_domain(name: str) -> str:
    """Registrable-ish base: last two labels (best-effort; fine for wildcard calibration)."""
    parts = (name or "").strip().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


_LABEL = re.compile(r"^(?:\*|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)$")
_PORT = re.compile(r":\d+$")


def hostname(value: str) -> str:
    """A line as the hostname dnsx should ask about ('' when it cannot be one): URLs give their host, a :port and
    surrounding dots go, and every label must be a valid DNS label - dnsx counts a blank line or an empty label as
    'failed to resolve' without sending a query, which would read as a resolver problem."""
    s = (value or "").strip()
    if not s or s.startswith("#"):
        return ""
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return ""
    s = _PORT.sub("", s).lower().strip(".")
    if not s or len(s) > 253 or not all(_LABEL.match(lb) for lb in s.split(".")):
        return ""
    return s


def _names_from(lines, suffix: str = "") -> list[str]:
    out, seen = [], set()
    for ln in lines:
        word = (ln or "").strip().strip(".")
        name = hostname(f"{word}.{suffix}" if suffix and word else word) if not word.startswith("#") else ""
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _complete_lines(stdout: str) -> str:
    """What dnsx printed before it stopped. dnsx prints each result to stdout as it goes (unbuffered), while the
    -o file sits in a write buffer that is lost when the process is killed - so after a kill or a crash stdout is
    the only record. A last line without its newline may be cut in half, so it is dropped."""
    text = stdout or ""
    return text if text.endswith("\n") else text[: text.rfind("\n") + 1]


_ANSWER = re.compile(r"^(\S+)\s+\[([A-Z]+)\]$")


def _sort_answers(text: str) -> tuple[list[str], set, dict]:
    """(resolved names, NXDOMAIN names, {name: other response code}). An untagged line (wildcard mode prints bare
    names, after filtering) is a name that resolves."""
    resolved, nx, bad = [], set(), {}
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        m = _ANSWER.match(ln)
        if not m:
            resolved.append(ln.lower())
        elif m.group(2) == "NOERROR":
            resolved.append(m.group(1).lower())
        elif m.group(2) == "NXDOMAIN":
            nx.add(m.group(1).lower())
        else:
            bad[m.group(1).lower()] = m.group(2)
    return list(dict.fromkeys(resolved)), nx, bad


# dnsx's own count of names it never got a DNS response for (it still exits 0)
_DROPPED = re.compile(r"(\d+) domains? failed to resolve")


def _dropped(result) -> int:
    m = _DROPPED.search(result.stderr or "")
    return int(m.group(1)) if m else 0


def _failed(result, timeout: int) -> str | None:
    """Why a dnsx run was cut short, or None when it ran to the end."""
    if result.timed_out:
        return f"dnsx timed out after {timeout}s"
    if result.returncode not in (0, None):
        return process.failure(result, "dnsx", False, timeout) or f"dnsx failed (exit {result.returncode})"
    return None


def resolve(names: list[str], *, wildcard_base: str = "", resp: bool = False, rate: int = DEFAULT_RATE,
            timeout: int = 120, dbg=None) -> dict:
    """Run dnsx over `names` (already cleaned by hostname()). Returns
    {"resolved": [...], "unchecked": [...], "lost": n, "why": str|None, "detail": str}: `why` is set when the run
    was cut short (then `resolved` is what it confirmed before that); `unchecked` names got no usable answer;
    `lost` counts names dnsx never got a reply for in wildcard mode, where they cannot be named."""
    listf = fsutil.temp_file("dnsx_in_")
    with open(listf, "w", encoding="utf-8") as fh:
        fh.write("\n".join(names) + "\n")
    out = fsutil.temp_file("dnsx_out_")
    cmd = ["dnsx", "-duc", "-silent", "-rcode", _RCODES, "-a", "-aaaa", "-cname", "-l", listf, "-o", out]
    if wildcard_base:
        cmd += ["-wd", wildcard_base]
    if resp:
        cmd += ["-resp"]
    if rate and rate > 0:
        cmd += ["-rl", str(rate)]
    secs = time_for(len(names), rate, timeout)
    if dbg:
        dbg(f"Command: {process.format_command(cmd)}  (timeout {secs}s for {len(names)} name(s))")
    result = process.run(cmd, timeout=secs)
    raw = fsutil.read_text(out)
    fsutil.remove(out)
    fsutil.remove(listf)
    why = _failed(result, secs)
    resolved, nx, bad = _sort_answers(_complete_lines(result.stdout) if why else raw)
    res = {"resolved": resolved, "unchecked": [], "lost": 0, "why": why, "detail": ""}
    if why:
        return res
    if wildcard_base:
        res["lost"] = _dropped(result)
        if res["lost"]:
            res["detail"] = f"no reply for {res['lost']}"
        return res
    answered = set(resolved) | nx | set(bad)
    silent = [n for n in names if n not in answered]
    res["unchecked"] = [n for n in names if n in bad] + silent
    counts: dict = {}
    for code in bad.values():
        counts[code] = counts.get(code, 0) + 1
    parts = [f"{code} for {k}" for code, k in sorted(counts.items(), key=lambda x: -x[1])]
    if silent:
        parts.append(f"no reply for {len(silent)}")
    res["detail"] = ", ".join(parts)
    return res


def run(args) -> int:
    dbg = debug_logger(args.debug)
    if args.domain and args.wordlist:                      # BRUTE mode
        if not os.path.isfile(args.wordlist):
            output_result([], args.output, f"wordlist not found: {args.wordlist}")
            return 1
        given = _read_lines(args.wordlist)
        names = _names_from(given, hostname(args.domain))
        wd_base = args.domain
    elif args.listfile:                                    # resolve a FILE
        if not os.path.isfile(args.listfile):
            output_result([], args.output, f"list not found: {args.listfile}")
            return 1
        given = _read_lines(args.listfile)
        names = _names_from(given)
        wd_base = args.domain or _base_domain(names[0] if names else "")
    elif args.target and args.target.strip():              # single name (original behaviour)
        given = [args.target]
        names = _names_from(given)
        wd_base = args.domain or _base_domain(names[0] if names else args.target)
    else:
        output_result([], args.output, "Nothing to resolve (give a name, --list FILE, or --domain+--wordlist).")
        return 1
    skipped = sum(1 for ln in given if ln.strip()) - len(names)
    if skipped > 0:
        dbg(f"skipped {skipped} line(s) that are not hostnames (or repeat one)")
    if not names:                                          # nothing that could resolve
        output_result([], args.output)
        return 0

    r = resolve(names, wildcard_base=wd_base if args.wildcard else "", resp=args.resp, rate=args.rate,
                timeout=args.timeout, dbg=dbg)
    lines, n = r["resolved"], len(names)
    if r["why"]:                                           # cut short or crashed: only a part was checked
        note = " (wildcard filtering reports only at the end, so none are listed)" if args.wildcard and not lines else ""
        dbg(f"{r['why']}; {len(lines)} name(s) confirmed before it stopped")
        output_result(lines, args.output, f"{r['why']}: not all of the {n} name(s) were checked; "
                                          f"{len(lines)} resolved before it stopped{note}")
        return 1
    dbg(f"dnsx: {len(lines)} of {n} resolve")
    bad = len(r["unchecked"]) or r["lost"]
    if bad:                                                # finished, but the resolver gave no answer for some
        output_result(lines, args.output,
                      f"dnsx could not check {bad} of the {n} name(s) - no usable DNS answer ({r['detail']}) - so "
                      f"they are unknown, not 'does not resolve'; {len(lines)} resolved",
                      extra={"unchecked": r["unchecked"][:5000]} if r["unchecked"] else None)
        return 1
    output_result(lines, args.output)
    return 0


def brute(domain: str, wordlist: str, *, wildcard: bool = False, resp: bool = False,
          rate: int = DEFAULT_RATE, timeout: int = 120, dbg=None, stats: dict | None = None) -> list[str] | None:
    """Resolve ``<word>.<domain>`` for each word in ``wordlist``; return the names that resolve. ``wildcard``
    adds dnsx ``-wd`` filtering. Returns None when dnsx was cut short or exited with an error, or when the
    resolver answered at most half of the words (refused, failed or silent - a resolver problem, not a domain
    with no subdomains): a hard failure, distinct from ``[]`` (ran fine, nothing resolved). A few words with no
    usable answer (a broken delegation, a lost packet) are counted in ``stats['unchecked']`` instead. Emits no
    envelope, so callers can post-process the result (e.g. fall back to an unfiltered pass when filtering removed
    everything). Throttled to ``rate`` words/sec; the timeout grows to fit the wordlist."""
    names = _names_from(_read_lines(wordlist), hostname(domain))
    if not names:
        return []
    r = resolve(names, wildcard_base=domain if wildcard else "", resp=resp, rate=rate, timeout=timeout, dbg=dbg)
    bad = len(r["unchecked"]) or r["lost"]
    if stats is not None:
        stats["unchecked"] = bad
    if r["why"] or bad * 2 >= len(names):
        if dbg:
            dbg(f"{r['why'] or 'no usable DNS answer (' + r['detail'] + ')'}: no complete result")
        return None
    if bad and dbg:
        dbg(f"{bad} of {len(names)} word(s) got no usable answer ({r['detail']})")
    return r["resolved"]
