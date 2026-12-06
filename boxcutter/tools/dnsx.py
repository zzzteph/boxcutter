"""dnsx - check which names exist in DNS, brute-force a domain, and filter wildcard DNS. Port of app:dnsx, extended.

Modes (pick one):
  dnsx sub.example.com                         # check ONE name (original behaviour)
  dnsx --list names.txt                        # check a FILE of names
  dnsx --domain example.com --wordlist subs.txt  # BRUTE: check <word>.example.com for each word (--domain a,b: both)
Add --wildcard (with one --domain, or a base inferred from the names) to DROP wildcard-DNS false positives.

Light on the network: one CNAME query per name decides (see resolve()), so a name costs 1-2 queries (dnsx asks
again when an answer is empty) - about 2,000 for a 1,000-word brute-force of a normal domain. Throttled by
default: --rate names per second; dnsx itself runs 100 threads with no limit, a burst that floods a home or
office network. The process timeout grows with the number of names so a throttled run is not cut short.

Every name is accounted for: NOERROR means it exists, NXDOMAIN that it does not, and a name the resolver refused,
failed (SERVFAIL) or never answered - also when asked a second time - was NOT checked: a run with such names is
an error (exit 1) whose data holds the names that did resolve and whose ``unchecked`` lists the others, never a
quiet "does not resolve". So is a run that was cut short or crashed. Input lines that cannot be a hostname
(blank, comments, empty labels, labels over 63 characters) are skipped - they cannot resolve; Unicode names are
asked in their xn-- form. --wildcard filters only the names that resolve, and keeps only names with an address
(dnsx -wd drops an alias whose target is gone)."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

from ..core import fsutil, process
from ..core.args import add_common_args
from ..core.envelope import debug_logger, output_result

NAME = "dnsx"
DEFAULT_RATE = 50          # names per second (1-2 DNS queries each)
KIND = "urls"
HELP = ("Check which names exist in DNS, brute-force a domain (--domain --wordlist), filter wildcards (--wildcard). "
        "Names the resolver did not answer are reported as unchecked, not as 'does not resolve'.")
# every answer gets a line with its response code; anything else (or no line at all) means the name was not checked
_RCODES = "noerror,nxdomain,servfail,refused,formerr,notimp"
_SAMPLE = 5                # names asked again first when most failed, to tell a dead resolver from a broken zone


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
                        help=f"names checked per second, 1-2 DNS queries each [{DEFAULT_RATE}]; "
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


_LABEL = re.compile(r"\*|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")      # used with fullmatch: no stray newline
_PORT = re.compile(r":\d+$")


def hostname(value: str) -> str:
    """A line as the hostname dnsx should ask about ('' when it cannot be one): URLs give their host, a :port and
    surrounding dots go, a Unicode name becomes its xn-- form, and every label must be a valid DNS label - dnsx
    counts a blank line or an empty label as 'failed to resolve' without sending a query, which would read as a
    resolver problem."""
    s = (value or "").strip()
    if not s or s.startswith("#"):
        return ""
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return ""
    s = _PORT.sub("", s).strip(".")
    if s and not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    s = s.lower()
    if not s or len(s) > 253 or not all(_LABEL.fullmatch(lb) for lb in s.split(".")):
        return ""
    return s


def domain_name(value: str) -> str:
    """A base domain to put words under (brute mode, wildcard filtering): a valid hostname without wildcards,
    else '' - never an empty suffix, which would send the bare words to the resolver."""
    d = hostname(value)
    return d if d and "*" not in d.split(".") else ""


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


def _run_dnsx(names: list[str], flags: list[str], rate: int, timeout: int, dbg) -> tuple:
    """One dnsx pass over `names`: (process result, what it printed, why it was cut short or None)."""
    listf = fsutil.temp_file("dnsx_in_")
    with open(listf, "w", encoding="utf-8") as fh:
        fh.write("\n".join(names) + "\n")
    out = fsutil.temp_file("dnsx_out_")
    cmd = ["dnsx", "-duc", "-silent", *flags, "-l", listf, "-o", out]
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
    return result, (_complete_lines(result.stdout) if why else raw), why


def _codes(names: list[str], flag: str, rate: int, timeout: int, dbg) -> tuple:
    """Ask dnsx one query type per name and read each name's response code:
    ({name: "NOERROR" | "NXDOMAIN" | other code | None for no reply}, why cut short or None)."""
    _r, text, why = _run_dnsx(names, ["-rcode", _RCODES, flag], rate, timeout, dbg)
    resolved, nx, bad = _sort_answers(text)
    code: dict = {n: None for n in names}
    code.update({n: "NXDOMAIN" for n in nx if n in code})
    code.update({n: c for n, c in bad.items() if n in code})
    code.update({n: "NOERROR" for n in resolved if n in code})
    return code, why


def resolve(names: list[str], *, wildcard_base: str = "", resp: bool = False, rate: int = DEFAULT_RATE,
            timeout: int = 120, dbg=None) -> dict:
    """Run dnsx over `names` (already cleaned by hostname()). Returns
    {"resolved": [...], "unchecked": [...], "lost": n, "filtered": n, "why": str|None, "detail": str}:
    `why` is set when a pass was cut short (then `resolved` is what was confirmed before that, unfiltered);
    `unchecked` names got no usable answer; with `wildcard_base`, `filtered` names were dropped as wildcard-DNS
    matches and `lost` counts names the filtering pass got no reply for (dnsx does not say which).

    One CNAME query per name decides: NOERROR means the name exists - an address, an alias, or an alias whose
    target is gone (a takeover candidate, which an A query would call NXDOMAIN) - and NXDOMAIN means it does not.
    (dnsx reports the code of the last query type it sends, so asking A+AAAA+CNAME gave this same code for three
    times the queries.) A server that mishandles CNAME queries (RFC 4074) answers SERVFAIL or NOTIMP, and a reply
    can get lost: those names are asked once more, for A - unless most names failed, which is the resolver
    refusing or failing, not one server. Wildcard filtering (dnsx -wd) then runs only on the names that resolve,
    so a refused or failed name is reported as unchecked instead of vanishing in it."""
    code, why = _codes(names, "-cname", rate, timeout, dbg)
    usable = ("NOERROR", "NXDOMAIN")
    again = [] if why else [n for n in names if code[n] not in usable]
    if again and len(again) * 2 >= len(names):
        # most names failed: the resolver refusing or down (asking again would only double that), or a zone whose
        # servers cannot answer CNAME queries - a few A queries tell which
        sample, again = again[:_SAMPLE], again[_SAMPLE:]
        code_s, _ = _codes(sample, "-a", rate, timeout, dbg)
        code.update({n: c for n, c in code_s.items() if c in usable})
        if not any(c in usable for c in code_s.values()):
            again = []
    if again:
        if dbg:
            dbg(f"asking {len(again)} name(s) with no usable answer again (A query)")
        code2, _why2 = _codes(again, "-a", rate, timeout, dbg)
        code.update({n: c for n, c in code2.items() if c in usable})
    resolved = [n for n in names if code[n] == "NOERROR"]
    res = {"resolved": resolved, "unchecked": [], "lost": 0, "filtered": 0, "why": why, "detail": ""}
    if why:
        return res
    res["unchecked"] = [n for n in names if code[n] not in ("NOERROR", "NXDOMAIN")]
    counts: dict = {}
    for n in res["unchecked"]:
        c = code[n] or "no reply"
        counts[c] = counts.get(c, 0) + 1
    res["detail"] = ", ".join(f"{c} for {k}" for c, k in sorted(counts.items(), key=lambda x: -x[1]))
    if wildcard_base and resolved:
        result, text, why = _run_dnsx(resolved, ["-a", "-wd", wildcard_base], rate, timeout, dbg)
        if why:
            res["why"] = f"{why} while filtering wildcard DNS (the names listed are not filtered)"
            return res
        seen = set(resolved)
        kept = [n for n in _sort_answers(text)[0] if n in seen]
        res["lost"] = min(_dropped(result), len(resolved) - len(kept))
        res["filtered"] = len(resolved) - len(kept) - res["lost"]
        res["unfiltered"], res["resolved"] = resolved, kept
        if res["lost"]:
            res["detail"] = ", ".join(x for x in (res["detail"], f"no reply for {res['lost']} while filtering "
                                                                 "wildcard DNS") if x)
    return res


def run(args) -> int:
    dbg = debug_logger(args.debug)
    domains = [domain_name(d) for d in (args.domain or "").split(",") if d.strip()]
    if args.domain and (not domains or not all(domains)):
        output_result([], args.output, f"not a valid domain: {args.domain!r}")
        return 1
    if args.wildcard and len(domains) > 1:
        output_result([], args.output, "--wildcard filters against one --domain; give one domain per run")
        return 1
    if args.domain and args.wordlist:                      # BRUTE mode
        if not os.path.isfile(args.wordlist):
            output_result([], args.output, f"wordlist not found: {args.wordlist}")
            return 1
        words = _read_lines(args.wordlist)
        given = [w for d in domains for w in words]
        names = [n for d in domains for n in _names_from(words, d)]
        names = list(dict.fromkeys(names))
        wd_base = domains[0]
    elif args.listfile:                                    # resolve a FILE
        if not os.path.isfile(args.listfile):
            output_result([], args.output, f"list not found: {args.listfile}")
            return 1
        given = _read_lines(args.listfile)
        names = _names_from(given)
        wd_base = domains[0] if domains else _base_domain(names[0] if names else "")
    elif args.target and args.target.strip():              # single name (original behaviour)
        given = [args.target]
        names = _names_from(given)
        wd_base = domains[0] if domains else _base_domain(names[0] if names else "")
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
    dbg(f"dnsx: {len(lines)} of {n} resolve" + (f" ({r['filtered']} dropped as wildcard DNS)" if r["filtered"] else ""))
    bad = len(r["unchecked"]) + r["lost"]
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
    adds dnsx ``-wd`` filtering (on the names that resolve; ``stats['unfiltered']`` keeps them all). Returns None
    when the domain is not a valid name, when dnsx was cut short or exited with an error, or when the resolver
    answered at most half of the words (refused, failed or silent - a resolver problem, not a domain with no
    subdomains): a hard failure, distinct from ``[]`` (ran fine, nothing resolved). A few words with no usable
    answer (a broken delegation, a lost packet) are counted in ``stats['unchecked']`` instead. Emits no envelope,
    so callers can post-process the result. Throttled to ``rate`` words/sec; the timeout grows to fit."""
    base = domain_name(domain)
    if not base:
        if dbg:
            dbg(f"not a valid domain: {domain!r}")
        return None
    names = _names_from(_read_lines(wordlist), base)
    if not names:
        return []
    r = resolve(names, wildcard_base=base if wildcard else "", resp=resp, rate=rate, timeout=timeout, dbg=dbg)
    bad = len(r["unchecked"]) + r["lost"]
    if stats is not None:
        stats["unchecked"] = bad
        stats["filtered"] = r["filtered"]
    if r["why"] or bad * 2 >= len(names):
        if dbg:
            dbg(f"{r['why'] or 'no usable DNS answer (' + r['detail'] + ')'}: no complete result")
        return None
    if bad and dbg:
        dbg(f"{bad} of {len(names)} word(s) got no usable answer ({r['detail']})")
    if stats is not None:
        stats["unfiltered"] = r.get("unfiltered", r["resolved"])
    return r["resolved"]
