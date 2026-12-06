"""dns-brute - subdomain brute-force with a bundled default wordlist (wraps dnsx).

Active and loud: about 8,000 DNS queries for the bundled 1,000 words (most words do not resolve, and dnsx asks
twice for each of A, AAAA and CNAME when the answer is empty, plus a wildcard check), and up to about 14,000 when
smart mode retries without wildcard filtering. So no built-in recon workflow runs it any more; call it on its own
when you want it. Throttled like dnsx (--rate words/sec, 0 = unthrottled).

Convenience over `dnsx --domain <d> --wordlist <FILE>`: give just the domain and it resolves
``<word>.<domain>`` for every word in boxcutter's bundled subdomain wordlist (``data/subdomains.txt``),
overridable with --wordlist. Blank lines, comments and words that cannot form a hostname are skipped. If the
resolver answers at most half of the words (refused, failed or silent) the run is an error, not "no subdomains";
a few words without a usable answer are counted in the envelope's ``unchecked``.

Wildcard-DNS filtering (dnsx ``-wd``) is chosen with --wildcard:
  smart (default) - run WITH -wd, but if it removes EVERY result, retry WITHOUT it and return that set.
                    Keeps wildcard noise out normally, yet never returns nothing just because the real
                    hosts share the wildcard's IP (common behind a CDN like Cloudflare - the weakpass.com case).
  on              - always filter (return the -wd result even when it is empty).
  off             - never filter.
The envelope's ``extra.wildcard`` reports which pass produced the results (and whether smart fell back).
"""

from __future__ import annotations

import os

from . import dnsx
from ..core.args import add_common_args
from ..core.envelope import debug_logger, output_result

NAME = "dns-brute"
KIND = "urls"
HELP = ("Brute-force a domain's subdomains with boxcutter's bundled wordlist (wraps dnsx). "
        "Give just the domain; --wordlist overrides the default.")

# Bundled default wordlist - ships in the image (COPY boxcutter -> /opt/boxcutter/boxcutter).
DEFAULT_WORDLIST = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "subdomains.txt")


def add_arguments(parser) -> None:
    parser.add_argument("domain", help="Base domain to brute-force (e.g. example.com)")
    parser.add_argument("--wordlist", metavar="FILE", default=None,
                        help="subdomain wordlist (default: boxcutter's bundled subdomains.txt)")
    parser.add_argument("--wildcard", choices=["smart", "on", "off"], default="smart",
                        help="wildcard-DNS filtering (dnsx -wd): 'smart' (default) filters but falls back to "
                             "unfiltered when -wd removes ALL results (the CDN case); 'on' always filters; "
                             "'off' never filters")
    parser.add_argument("--resp", action="store_true", help="kept for compatibility; has no effect")
    parser.add_argument("--rate", type=int, default=dnsx.DEFAULT_RATE,
                        help=f"words resolved per second, each an A+AAAA+CNAME lookup [{dnsx.DEFAULT_RATE}]; "
                             "0 = unthrottled (dnsx's 100-thread burst)")
    parser.add_argument("--timeout", type=int, default=300, help="Process timeout in seconds")
    add_common_args(parser)


def run(args) -> int:
    dbg = debug_logger(args.debug)
    wordlist = args.wordlist or DEFAULT_WORDLIST
    if not os.path.isfile(wordlist):
        output_result([], args.output, f"wordlist not found: {wordlist}")
        return 1

    stats: dict = {}

    def _brute(wildcard: bool):
        return dnsx.brute(args.domain, wordlist, wildcard=wildcard, resp=args.resp,
                          rate=args.rate, timeout=args.timeout, dbg=dbg, stats=stats)

    if args.wildcard == "off":
        lines, note = _brute(False), "off"
    elif args.wildcard == "on":
        lines, note = _brute(True), "on"
    else:                                        # smart
        lines = _brute(True)
        if lines or lines is None:               # -wd kept something (or hard-failed): use as-is
            note = "on"
        else:                                    # -wd removed every result: fall back to unfiltered
            dbg("wildcard (-wd) removed all results; retrying without it")
            lines, note = _brute(False), "off (fell back: the -wd pass kept nothing)"

    if lines is None:
        output_result([], args.output, "dnsx failed, timed out, or the resolver did not answer most of the "
                                       "words: no complete result")
        return 1
    dbg(f"dns-brute: {len(lines)} resolved (wildcard {note})")
    extra = {"domain": args.domain, "wildcard": note, "count": len(lines)}
    if stats.get("unchecked"):
        extra["unchecked"] = stats["unchecked"]          # words with no usable answer (best-effort discovery)
    output_result(lines, args.output, extra=extra)
    return 0
