"""dnsx - resolve names (A/AAAA/CNAME), brute-force a domain, and filter wildcard DNS. Port of app:dnsx, extended.

Modes (pick one):
  dnsx sub.example.com                         # resolve ONE name (original behaviour)
  dnsx --list names.txt                        # resolve a FILE of names
  dnsx --domain example.com --wordlist subs.txt  # BRUTE: resolve <word>.example.com for each word
Add --wildcard (with --domain, or a base inferred from the names) to DROP wildcard-DNS false positives, and --resp to
include the resolved A/CNAME record on each line (host [A] 1.2.3.4  /  host [CNAME] target).

Throttled by default: --rate names per second. A name that resolves costs 3 queries (A, AAAA, CNAME); one that
does not costs 6, because dnsx asks again when an answer is empty; --wildcard adds more. dnsx itself runs 100
threads with no limit, a burst of thousands of queries a second that floods a home or office network. The process
timeout grows with the number of names so a throttled run is not cut short.

A run that is cut short, exits with an error, or got no DNS answer at all for some names (resolver unreachable or
overloaded - dnsx only warns and exits 0) is reported as an error (exit 1), never as a complete answer: a name
it could not ask about is not a name that does not resolve. The data holds the names it did confirm; after a
timeout or crash with --wildcard that is nothing, because dnsx reports wildcard-filtered names only at the end."""

from __future__ import annotations

import os
import re

from ..core import fsutil, process
from ..core.args import add_common_args
from ..core.envelope import debug_logger, output_result

NAME = "dnsx"
DEFAULT_RATE = 50          # names per second (3 DNS queries each - A, AAAA, CNAME - or 6 for a name that does not resolve)
KIND = "urls"
HELP = ("Resolve names, brute-force a domain (--domain --wordlist), and filter wildcards (--wildcard). "
        "A/AAAA/CNAME; --resp adds the record.")


def add_arguments(parser) -> None:
    parser.add_argument("target", nargs="?", help="A single subdomain to resolve (or use --list / --domain+--wordlist)")
    parser.add_argument("--list", dest="listfile", metavar="FILE", help="resolve a file of names (one per line)")
    parser.add_argument("--domain", help="base domain to brute-force (with --wordlist)")
    parser.add_argument("--wordlist", metavar="FILE", help="subdomain wordlist for brute mode (with --domain)")
    parser.add_argument("--wildcard", action="store_true",
                        help="drop wildcard-DNS false positives (uses --domain, else infers the base from the names)")
    parser.add_argument("--resp", action="store_true", help="append the resolved A/CNAME record to each line")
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


def _count_lines(path: str) -> int:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sum(1 for ln in fh if ln.strip())
    except OSError:
        return 0


def _base_domain(name: str) -> str:
    """Registrable-ish base: last two labels (best-effort; fine for wildcard calibration)."""
    parts = (name or "").strip().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


# dnsx annotates each line with the DNS response code (because we pass -rcode noerror). Strip it so the
# output is bare hostnames, like subfinder - or `host [A] 1.2.3.4` when --resp added the record (record
# tags like [A]/[CNAME]/[AAAA] are kept; only the rcode tag is removed).
_RCODE_TAG = re.compile(r"\s*\[(?:NOERROR|NXDOMAIN|SERVFAIL|REFUSED|NOTIMP|FORMERR)\]")


def _clean_lines(raw: str) -> list[str]:
    out = []
    for ln in raw.splitlines():
        ln = _RCODE_TAG.sub("", ln).strip()
        if ln:
            out.append(ln)
    return out


def _printed_lines(stdout: str) -> list[str]:
    """Names dnsx printed before it stopped. dnsx prints each result to stdout as it goes (unbuffered), while the
    -o file sits in a write buffer that is lost when the process is killed - so after a kill or a crash stdout is
    the only record. A last line without its newline may be cut in half, so it is dropped."""
    text = stdout or ""
    if not text.endswith("\n"):
        text = text[: text.rfind("\n") + 1]
    return _clean_lines(text)


# dnsx's own count of names it never got a DNS response for (it still exits 0)
_DROPPED = re.compile(r"(\d+) domains? failed to resolve")


def _dropped(result) -> int:
    m = _DROPPED.search(result.stderr or "")
    return int(m.group(1)) if m else 0


def _failed(result, timeout: int) -> str | None:
    """Why a dnsx run cannot be trusted as a complete answer, or None when it finished cleanly."""
    if result.timed_out:
        return f"dnsx timed out after {timeout}s"
    if result.returncode not in (0, None):
        return process.failure(result, "dnsx", False, timeout) or f"dnsx failed (exit {result.returncode})"
    return None


def run(args) -> int:
    dbg = debug_logger(args.debug)
    cmd = ["dnsx", "-duc", "-rcode", "noerror", "-silent", "-a", "-aaaa", "-cname"]
    tmp_in = None

    if args.domain and args.wordlist:                      # BRUTE mode
        if not os.path.isfile(args.wordlist):
            output_result([], args.output, f"wordlist not found: {args.wordlist}")
            return 1
        cmd += ["-d", args.domain, "-w", args.wordlist]
        wd_base = args.domain
        names = _count_lines(args.wordlist)
    elif args.listfile:                                    # resolve a FILE
        if not os.path.isfile(args.listfile):
            output_result([], args.output, f"list not found: {args.listfile}")
            return 1
        cmd += ["-l", args.listfile]
        names = _count_lines(args.listfile)
        wd_base = args.domain or _base_domain(next((ln.strip() for ln in open(args.listfile, encoding="utf-8")
                                                    if ln.strip()), ""))
    elif args.target and args.target.strip():              # single name (original behaviour)
        tmp_in = fsutil.temp_file("dnsx_in_")
        with open(tmp_in, "w", encoding="utf-8") as fh:
            fh.write(args.target.strip())
        cmd += ["-l", tmp_in]
        wd_base = args.domain or _base_domain(args.target)
        names = 1
    else:
        output_result([], args.output, "Nothing to resolve (give a name, --list FILE, or --domain+--wordlist).")
        return 1

    if args.wildcard and wd_base:
        cmd += ["-wd", wd_base]                            # dnsx wildcard filtering
    if args.resp:
        cmd += ["-resp"]
    if args.rate and args.rate > 0:
        cmd += ["-rl", str(args.rate)]

    result_file = fsutil.temp_file("dnsx_out_")
    cmd += ["-o", result_file]
    timeout = time_for(names, args.rate, args.timeout)
    dbg(f"Command: {process.format_command(cmd)}  (timeout {timeout}s for {names} name(s))")

    result = process.run(cmd, timeout=timeout)
    if tmp_in:
        fsutil.remove(tmp_in)
    raw = fsutil.read_text(result_file)
    fsutil.remove(result_file)

    why = _failed(result, timeout)
    if why:                                                # cut short or crashed: only a part was checked
        lines = _printed_lines(result.stdout)
        note = (" (wildcard filtering reports only at the end, so none are listed)"
                if args.wildcard and wd_base and not lines else "")
        dbg(f"{why}; {len(lines)} name(s) confirmed before it stopped")
        output_result(lines, args.output, f"{why}: not all of the {names} name(s) were checked; "
                                          f"{len(lines)} resolved before it stopped{note}")
        return 1
    lines = _clean_lines(raw)
    dbg(f"dnsx: {len(lines)} resolved line(s)")
    dropped = _dropped(result)
    if dropped:                                            # finished, but never got to ask about some names
        output_result(lines, args.output, f"dnsx got no DNS answer for {dropped} of the {names} name(s) (resolver "
                                          f"unreachable or overloaded), so they were not checked; "
                                          f"{len(lines)} resolved")
        return 1
    output_result(lines, args.output)
    return 0


def brute(domain: str, wordlist: str, *, wildcard: bool = False, resp: bool = False,
          rate: int = DEFAULT_RATE, timeout: int = 120, dbg=None) -> list[str] | None:
    """Resolve ``<word>.<domain>`` for each word in ``wordlist``; return the resolved lines
    (``host`` or ``host [A] 1.2.3.4`` with --resp). ``wildcard`` adds dnsx ``-wd`` filtering.
    Returns None when dnsx exited with an error, was cut short by the timeout, or got no DNS answer for some
    words (a hard failure; a partial list would read as a complete answer) - distinct from ``[]`` (ran fine,
    nothing resolved). Emits no envelope,
    so callers can post-process the result (e.g. fall back to an unfiltered pass when filtering removed
    everything). Throttled to ``rate`` words/sec; the timeout grows to fit the wordlist."""
    cmd = ["dnsx", "-duc", "-rcode", "noerror", "-silent", "-a", "-aaaa", "-cname",
           "-d", domain, "-w", wordlist]
    if wildcard:
        cmd += ["-wd", domain]
    if resp:
        cmd += ["-resp"]
    if rate and rate > 0:
        cmd += ["-rl", str(rate)]
    result_file = fsutil.temp_file("dnsx_out_")
    cmd += ["-o", result_file]
    timeout = time_for(_count_lines(wordlist), rate, timeout)
    if dbg:
        dbg(f"Command: {process.format_command(cmd)}  (timeout {timeout}s)")

    result = process.run(cmd, timeout=timeout)
    raw = fsutil.read_text(result_file)
    fsutil.remove(result_file)
    why = _failed(result, timeout) or (f"dnsx got no DNS answer for {_dropped(result)} name(s)"
                                       if _dropped(result) else None)
    if why:
        if dbg:
            dbg(f"{why}: partial result discarded")
        return None
    return _clean_lines(raw)
