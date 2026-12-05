"""katana-crawl - crawl a target URL with Katana. Port of app:katana-crawl."""

from __future__ import annotations

from ..core import fsutil, process
from ..core.args import add_common_args, add_header_arg, add_opt_args
from ..core.envelope import debug_logger, output_result
from ..core.urlfilter import keep_url
from ..core.validators import is_valid_url

NAME = "katana-crawl"
KIND = "urls"
HELP = "Crawl a target URL with Katana (supports --js / --params filters)."


def add_arguments(parser) -> None:
    parser.add_argument("target", help="Target URL")
    parser.add_argument("--timeout", type=int, default=120, help="Process timeout in seconds")
    parser.add_argument("--js", action="store_true", help="Return JS URLs only")
    parser.add_argument("--params", action="store_true", help="Return URLs with query params only")
    parser.add_argument("--read-only", action="store_true",
                        help="Do not auto-fill and submit forms (drops katana -aff), so the crawl only reads")
    add_opt_args(parser)
    add_header_arg(parser)
    add_common_args(parser)


def run(args) -> int:
    target = args.target.strip()
    dbg = debug_logger(args.debug)

    if not is_valid_url(target):
        output_result([], args.output, "Invalid URL.")
        return 1
    if args.js and args.params:
        output_result([], args.output, "Use either --js or --params, not both.")
        return 1

    crawled, err = _run_katana(target, args.timeout, args.opt_args, getattr(args, "header", []), dbg,
                               read_only=args.read_only)
    if err:                                   # katana did not crawl - that is not "no URLs"
        output_result([], args.output, err)
        return 1

    urls: list[str] = []
    for url in crawled:
        url = url.strip()
        if not keep_url(url, args.js, args.params):
            continue
        if url not in urls:
            urls.append(url)

    output_result(urls, args.output)
    return 0


def _run_katana(target: str, timeout: int, opt_args: str, headers: list[str], dbg,
                read_only: bool = False) -> tuple[list[str], str | None]:
    tmp = fsutil.temp_file("katana_")
    cmd = ["katana", "-u", target, "-fsu", "-xhr", "-jc", "-jsl", "-sc", "-kf", "all", "-silent", "-o", tmp]
    if not read_only:
        cmd.insert(cmd.index("-kf"), "-aff")      # automatic form fill submits forms: a write
    for header in headers:
        cmd += ["-H", header]
    extra = process.split_opt_args(opt_args)
    cmd += process.proxy_args("-proxy", extra) + extra
    dbg(f"Command: {process.format_command(cmd)}")

    result = process.run(cmd, timeout=timeout)
    if not result.successful():
        dbg(f"katana exited with a non-zero status ({result.returncode}).")

    output = fsutil.read_text(tmp)
    fsutil.remove(tmp)
    err = process.failure(result, "katana", bool(output.strip()), timeout)
    if err:
        return [], err

    urls: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if line and line not in urls:
            urls.append(line)
    return urls, None
