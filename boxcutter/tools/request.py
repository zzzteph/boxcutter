"""request - send ONE HTTP request (optionally as several roles, optionally mutated) and describe the response.

The primitive an automated hunter needs between "the crawler saw this endpoint" and "the scanner says it is
vulnerable": replay a request exactly, change one thing (a param, a path segment, a header), and see what came
back - status, length, a stable body hash, title, redirect, JSON shape, which --grep markers matched - without
shipping the whole body around.

With --roles-file and several --role values the SAME request is sent once per role (each role's headers, e.g. a
Cookie or Authorization, replace the request's own) and the responses are compared against the first role:
same status, length delta, body similarity. That is the raw material for access-control checks (does `user`
get `admin`'s page? does `anon` get `user`'s order?). Role `anon` is built in and sends no auth headers.

Redirects are NOT followed by default (a 302 to /login is the answer, not the login page); --follow follows.
"""
from __future__ import annotations

import difflib
import hashlib
import json as jsonlib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..core import http
from ..core.args import add_common_args, add_header_arg
from ..core.envelope import debug_logger, output_result
from ..core.validators import is_valid_url

NAME = "request"
KIND = "items"
HELP = "Send one HTTP request (as several roles, with mutations) and summarise/compare the responses."

_AUTH_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_VOLATILE = re.compile(r"\b\d{9,}\b|[0-9a-f]{32,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_KEEP_HEADERS = ("content-type", "location", "server", "x-powered-by", "access-control-allow-origin",
                 "access-control-allow-credentials", "www-authenticate", "content-security-policy",
                 "x-frame-options", "cache-control", "set-cookie", "content-length")


def add_arguments(parser) -> None:
    parser.add_argument("target", help="Request URL")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method (default GET)")
    parser.add_argument("--body", default=None, help="Request body (raw string; '@FILE' reads a file)")
    parser.add_argument("--body-type", choices=("auto", "form", "json", "raw"), default="auto",
                        help="How to treat --body for --set mutations and Content-Type (default: auto-detect)")
    parser.add_argument("--set", dest="sets", action="append", default=[], metavar="NAME=VALUE",
                        help="Set a param wherever it lives (query, form field, JSON key; dotted path for nested "
                             "JSON). A name that is not present is added to the query (GET) or the body.")
    parser.add_argument("--path-seg", dest="path_segs", action="append", default=[], metavar="INDEX=VALUE",
                        help="Replace path segment INDEX (0-based, empty segments ignored), e.g. 2=1043")
    parser.add_argument("--roles-file", default=None, metavar="FILE",
                        help='JSON {"role": {"headers": {"Cookie": "..."}}} - sessions to send the request as')
    parser.add_argument("--role", dest="roles", action="append", default=[], metavar="NAME",
                        help="Send as this role (repeatable; first one is the baseline). 'anon' = no auth.")
    parser.add_argument("--grep", dest="greps", action="append", default=[], metavar="REGEX",
                        help="Report whether this regex matches the response headers+body, with up to 3 matches "
                             "in context under 'matches' - searched over the FULL body, not the snippet (repeatable)")
    parser.add_argument("--follow", action="store_true", help="Follow redirects (default: off)")
    parser.add_argument("--max-body", type=int, default=1500, help="Body snippet length (default 1500)")
    parser.add_argument("--timeout", type=int, default=20, help="Timeout in seconds (default 20)")
    add_header_arg(parser)
    add_common_args(parser)


# -- request building ----------------------------------------------------------
def _headers(raw: list) -> dict:
    out = {}
    for h in raw or []:
        if ":" in h:
            k, v = h.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _body_type(body: str | None, declared: str, headers: dict) -> str:
    if declared != "auto":
        return declared
    if body is None:
        return "none"
    ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "").lower()
    if "json" in ctype:
        return "json"
    if "x-www-form-urlencoded" in ctype:
        return "form"
    s = body.lstrip()
    if s[:1] in ("{", "["):
        try:
            jsonlib.loads(body)
            return "json"
        except ValueError:
            pass
    if "=" in body and "\n" not in body and " " not in body.strip():
        return "form"
    return "raw"


def _set_json(doc, dotted: str, value) -> bool:
    parts = dotted.split(".")
    cur = doc
    for p in parts[:-1]:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        elif isinstance(cur, list) and p.isdigit() and int(p) < len(cur):
            cur = cur[int(p)]
        else:
            return False
    last = parts[-1]
    if isinstance(cur, dict) and last in cur:
        old = cur[last]
        cur[last] = _typed(value, old)
        return True
    if isinstance(cur, list) and last.isdigit() and int(last) < len(cur):
        cur[int(last)] = _typed(value, cur[int(last)])
        return True
    return False


def _typed(value: str, like):
    """Keep the JSON type of the value being replaced when the new value allows it (1043 stays a number)."""
    if isinstance(like, bool):
        return value.lower() in ("1", "true", "yes")
    if isinstance(like, int):
        try:
            return int(value)
        except ValueError:
            return value
    if isinstance(like, float):
        try:
            return float(value)
        except ValueError:
            return value
    return value


def build(url: str, method: str, body: str | None, btype: str, sets: list, path_segs: list):
    """Apply --path-seg and --set mutations. Returns (url, body, btype, applied[list of str])."""
    applied = []
    parts = urlsplit(url)
    path = parts.path
    if path_segs:
        segs = path.split("/")
        idx = [i for i, s in enumerate(segs) if s]
        for spec in path_segs:
            k, _, v = spec.partition("=")
            if k.strip().lstrip("-").isdigit() and int(k) < len(idx):
                segs[idx[int(k)]] = v
                applied.append(f"path[{k}]={v}")
        path = "/".join(segs)
    query = parse_qsl(parts.query, keep_blank_values=True)
    doc = None
    form = None
    if btype == "json" and body:
        doc = jsonlib.loads(body)
    elif btype == "form" and body is not None:
        form = parse_qsl(body, keep_blank_values=True)
    for spec in sets:
        name, _, value = spec.partition("=")
        name = name.strip()
        if not name:
            continue
        if any(k == name for k, _ in query):
            query = [(k, value if k == name else v) for k, v in query]
            applied.append(f"query.{name}")
        elif doc is not None and _set_json(doc, name, value):
            applied.append(f"json.{name}")
        elif form is not None and any(k == name for k, _ in form):
            form = [(k, value if k == name else v) for k, v in form]
            applied.append(f"form.{name}")
        elif method.upper() in ("GET", "HEAD", "DELETE", "OPTIONS") or (doc is None and form is None):
            query.append((name, value))
            applied.append(f"query+{name}")
        elif doc is not None and isinstance(doc, dict):
            doc[name] = value
            applied.append(f"json+{name}")
        elif form is not None:
            form.append((name, value))
            applied.append(f"form+{name}")
    if doc is not None:
        body = jsonlib.dumps(doc, separators=(",", ":"))
    elif form is not None:
        body = urlencode(form)
    url = urlunsplit((parts.scheme, parts.netloc, path, urlencode(query), parts.fragment))
    return url, body, btype, applied


# -- response summary ----------------------------------------------------------
def _norm(body: str) -> str:
    return _VOLATILE.sub("#", body)


def _json_shape(body: str, ctype: str):
    if "json" not in ctype and not body.lstrip()[:1] in ("{", "["):
        return None
    try:
        doc = jsonlib.loads(body)
    except ValueError:
        return None
    if isinstance(doc, dict):
        return {"type": "object", "keys": sorted(doc.keys())[:40]}
    if isinstance(doc, list):
        first = doc[0] if doc else None
        return {"type": "array", "len": len(doc),
                "item_keys": sorted(first.keys())[:40] if isinstance(first, dict) else None}
    return {"type": type(doc).__name__}


def _contexts(rx: str, blob: str, n: int = 3, pad: int = 80) -> list:
    """Up to n matches of rx with pad characters of context each side (searched over the whole blob)."""
    out = []
    try:
        for m in re.finditer(rx, blob, re.I):
            out.append(blob[max(0, m.start() - pad):m.end() + pad])
            if len(out) >= n:
                break
    except re.error:
        pass
    return out


def summarise(resp: dict, greps: list, max_body: int) -> dict:
    body = resp.get("body") or ""
    hdrs = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
    ctype = hdrs.get("content-type", "")
    m = _TITLE.search(body[:20000])
    blob = "\n".join(f"{k}: {v}" for k, v in hdrs.items()) + "\n\n" + body
    return {
        "status": resp.get("status"),
        "error": resp.get("error"),
        "length": resp.get("body_bytes") or len(body.encode("utf-8", "replace")),
        "hash": hashlib.sha1(_norm(body).encode("utf-8", "replace")).hexdigest()[:16],
        "time_ms": resp.get("time_ms"),
        "final_url": resp.get("final_url"),
        "content_type": ctype,
        "title": re.sub(r"\s+", " ", m.group(1)).strip()[:160] if m else None,
        "location": hdrs.get("location"),
        "headers": {k: hdrs[k] for k in _KEEP_HEADERS if k in hdrs},
        "json": _json_shape(body, ctype),
        "grep": {g: bool(re.search(g, blob, re.I)) for g in greps},
        "matches": {g: _contexts(g, blob) for g in greps},
        "body": body[:max_body],
        "_full": body,
    }


def similarity(a: str, b: str) -> float:
    a, b = _norm(a)[:30000], _norm(b)[:30000]
    if a == b:
        return 1.0
    return round(difflib.SequenceMatcher(None, a, b, autojunk=False).quick_ratio(), 3)


# -- run -----------------------------------------------------------------------
def _load_roles(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        data = jsonlib.load(fh)
    return {str(k): {str(h): str(v) for h, v in ((r or {}).get("headers") or {}).items()} for k, r in data.items()}


def run(args) -> int:
    dbg = debug_logger(args.debug)
    url = args.target.strip()
    if not is_valid_url(url):
        output_result([], args.output, "Invalid URL.")
        return 1
    body = args.body
    if body and body.startswith("@"):
        with open(body[1:], encoding="utf-8") as fh:
            body = fh.read()
    base_headers = _headers(args.header)
    try:
        roles = _load_roles(args.roles_file)
    except (OSError, ValueError) as exc:
        output_result([], args.output, f"Cannot read --roles-file: {exc}")
        return 1
    wanted = args.roles or [None]
    for r in wanted:
        if r not in (None, "anon") and r not in roles:
            output_result([], args.output, f"Unknown role {r!r} (not in --roles-file)")
            return 1

    btype = _body_type(body, args.body_type, base_headers)
    try:
        url2, body2, btype, applied = build(url, args.method, body, btype, args.sets, args.path_segs)
    except ValueError as exc:
        output_result([], args.output, f"Body is not valid {btype}: {exc}")
        return 1
    if btype == "json" and not any(k.lower() == "content-type" for k in base_headers):
        base_headers["Content-Type"] = "application/json"
    elif btype == "form" and not any(k.lower() == "content-type" for k in base_headers):
        base_headers["Content-Type"] = "application/x-www-form-urlencoded"

    items, fulls = [], []
    for role in wanted:
        hdrs = dict(base_headers)
        if role is not None:
            # a role's session replaces whatever auth the request carried; anon strips it
            hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _AUTH_HEADERS}
            hdrs.update(roles.get(role, {}))
        sess = http.session()
        dbg(f"request: {args.method.upper()} {url2} as {role or '-'}")
        resp = http.send(args.method, url2, sess=sess, headers=hdrs,
                         data=body2.encode("utf-8") if body2 is not None else None,
                         timeout=args.timeout, allow_redirects=args.follow)
        s = summarise(resp, args.greps, args.max_body)
        fulls.append(s.pop("_full"))
        items.append({"role": role or "-", "method": args.method.upper(), "url": url2,
                      "mutations": applied, **s})

    compare = None
    if len(items) > 1:
        base = items[0]
        compare = []
        for it, full in zip(items[1:], fulls[1:]):
            compare.append({
                "role": it["role"], "vs": base["role"],
                "same_status": it["status"] == base["status"],
                "same_hash": it["hash"] == base["hash"],
                "length_delta": (it["length"] or 0) - (base["length"] or 0),
                "similarity": similarity(fulls[0], full),
            })
    output_result(items, args.output, extra={"compare": compare} if compare is not None else None)
    return 0
