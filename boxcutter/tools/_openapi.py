"""Shared OpenAPI/Swagger spec loading (JSON first, YAML fallback)."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlencode, urlparse

_VERBS = ("get", "post", "put", "patch", "delete")


def parse_spec(body: str) -> tuple[Any, str | None]:
    """Parse a spec body. Returns ``(spec, error)``.

    JSON is tried first (most common), then YAML via PyYAML if installed. A
    ``None`` spec with a ``None`` error means "parsed but empty/falsy".
    """
    try:
        spec = json.loads(body)
    except json.JSONDecodeError:
        spec = None

    if spec:
        return spec, None

    try:
        import yaml  # type: ignore
    except ImportError:
        # Not JSON, and no YAML parser available. Most often the URL just isn't
        # a spec (e.g. a 404 HTML page); install PyYAML to also accept YAML.
        return None, "Could not parse spec as JSON or YAML."

    try:
        spec = yaml.safe_load(body)
    except Exception as exc:  # noqa: BLE001
        return None, f"Could not parse spec as JSON or YAML: {exc}"

    return spec, None


def is_spec(spec: Any) -> bool:
    """True when the parsed object looks like a Swagger/OpenAPI document."""
    return (
        isinstance(spec, dict)
        and ("swagger" in spec or "openapi" in spec)
        and isinstance(spec.get("paths"), dict)
    )


def base_url(spec: dict, spec_url: str | None = None) -> str | None:
    """Resolve the spec's server base URL (OpenAPI 3 ``servers`` or Swagger 2 host).

    A relative server URL (e.g. ``/api/v3``) or a missing server is resolved
    against ``spec_url``'s origin so endpoint URLs come out absolute/scannable.
    """
    origin = ""
    if spec_url:
        parts = urlparse(spec_url)
        if parts.scheme and parts.netloc:
            origin = f"{parts.scheme}://{parts.netloc}"

    servers = spec.get("servers")
    if servers and (servers[0] or {}).get("url"):
        raw = str(servers[0]["url"]).rstrip("/")
        if raw.startswith(("http://", "https://")):
            return raw
        return (origin + raw).rstrip("/") if origin else raw

    if spec.get("host"):
        scheme = (spec.get("schemes") or ["https"])[0]
        return f"{scheme}://{spec['host']}{spec.get('basePath', '')}".rstrip("/")

    return origin or None


def operations(spec: dict) -> list[dict]:
    """Flatten paths into ``{path, parameters}`` operations (one per verb)."""
    ops: list[dict] = []
    for path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        shared = methods.get("parameters") if isinstance(methods.get("parameters"), list) else []
        for verb, op in methods.items():
            if verb.lower() not in _VERBS or not isinstance(op, dict):
                continue
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            ops.append({"path": str(path), "parameters": [*shared, *op_params], "method": verb.upper(),
                        "op": op})
    return ops


# --- detailed operations (method, typed params, request body) -------------------------------------------

def _resolve(spec: dict, node: Any, depth: int = 0) -> Any:
    """Follow a local ``$ref`` (``#/components/...`` or ``#/definitions/...``); depth-capped against cycles."""
    while isinstance(node, dict) and isinstance(node.get("$ref"), str) and depth < 12:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        cur: Any = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is None:
                return {}
        node, depth = cur, depth + 1
    return node


def _sample(spec: dict, schema: Any, depth: int = 0) -> Any:
    """A small, type-correct sample value for a schema (example/default/enum first)."""
    schema = _resolve(spec, schema)
    if not isinstance(schema, dict) or depth > 4:
        return "test"
    for key in ("example", "default"):
        if key in schema and schema[key] is not None:
            return schema[key]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    for comb in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(comb), list) and schema[comb]:
            if comb == "allOf":
                merged: dict = {}
                for sub in schema[comb]:
                    val = _sample(spec, sub, depth + 1)
                    if isinstance(val, dict):
                        merged.update(val)
                return merged or _sample(spec, schema[comb][0], depth + 1)
            return _sample(spec, schema[comb][0], depth + 1)
    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((t for t in typ if t != "null"), "string")
    if typ == "object" or (typ is None and isinstance(schema.get("properties"), dict)):
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        return {k: _sample(spec, v, depth + 1) for k, v in list(props.items())[:30]}
    if typ == "array":
        return [_sample(spec, schema.get("items"), depth + 1)]
    if typ == "integer":
        return 1
    if typ == "number":
        return 1.0
    if typ == "boolean":
        return True
    fmt = schema.get("format", "")
    return {"email": "user@example.com", "uri": "https://example.com/", "url": "https://example.com/",
            "uuid": "00000000-0000-0000-0000-000000000001", "date": "2024-01-01",
            "date-time": "2024-01-01T00:00:00Z", "password": "Passw0rd!"}.get(fmt, "test")


def _ptype(spec: dict, p: dict) -> str:
    schema = _resolve(spec, p.get("schema") or {})
    typ = (schema.get("type") if isinstance(schema, dict) else None) or p.get("type") or "string"
    return typ if isinstance(typ, str) else "string"


def detailed_operations(spec: dict, spec_url: str | None = None) -> list[dict]:
    """One item per operation: method, concrete url, path template, typed params and a request-body sample.

    Params: ``{"name", "in": path|query|header|cookie|body, "type", "sample", "required"}``. A JSON/form body is
    flattened to its top-level properties (``in: body``) and also given whole as ``body`` (+ ``content_type``)."""
    base = base_url(spec, spec_url)
    if not base:
        return []
    out: list[dict] = []
    for op in operations(spec):
        o = op["op"]
        params: list[dict] = []
        for raw in op["parameters"]:
            p = _resolve(spec, raw)
            if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"]:
                continue
            where = p.get("in")
            if where == "body":                       # Swagger 2 body parameter
                body_schema = p.get("schema")
                o = {**o, "_sw2_body": body_schema}
                continue
            if where == "formData":
                where = "body"
            if where not in ("path", "query", "header", "cookie", "body"):
                continue
            sample = _sample(spec, p.get("schema") or p)
            params.append({"name": p["name"], "in": where, "type": _ptype(spec, p), "sample": sample,
                           "required": bool(p.get("required"))})

        content_type, body = "", None
        rb = _resolve(spec, o.get("requestBody") or {})
        content = rb.get("content") if isinstance(rb, dict) and isinstance(rb.get("content"), dict) else {}
        for ct in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
            if ct in content:
                content_type = ct
                body = _sample(spec, (content[ct] or {}).get("schema") or {})
                break
        if body is None and content:
            ct, media = next(iter(content.items()))
            content_type, body = ct, _sample(spec, (media or {}).get("schema") or {})
        if body is None and "_sw2_body" in o:
            content_type = ((o.get("consumes") or spec.get("consumes") or ["application/json"])[0])
            body = _sample(spec, o["_sw2_body"])
        if body is None and any(p["in"] == "body" for p in params):   # Swagger 2 formData
            content_type = "application/x-www-form-urlencoded"
            body = {p["name"]: p["sample"] for p in params if p["in"] == "body"}
        if isinstance(body, dict):
            known = {p["name"] for p in params if p["in"] == "body"}
            for k, v in body.items():
                if k not in known:
                    params.append({"name": k, "in": "body", "type": _json_type(v), "sample": v, "required": False})

        path = op["path"]
        for p in params:
            if p["in"] == "path":
                path = path.replace("{" + p["name"] + "}", str(p["sample"] if p["sample"] != "test" else 1))
        path = re.sub(r"\{[^}/]+\}", "1", path)
        query = {p["name"]: p["sample"] for p in params if p["in"] == "query"}
        url = base + path + ("?" + urlencode({k: _qs(v) for k, v in query.items()}) if query else "")
        item = {"method": op["method"], "url": url, "path": base + op["path"], "params": params,
                "auth": bool(o.get("security") if "security" in o else spec.get("security"))}
        if o.get("operationId"):
            item["operation_id"] = str(o["operationId"])[:80]
        if content_type:
            item["content_type"] = content_type
            item["body"] = body
        out.append(item)
    return out


def _json_type(v: Any) -> str:
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, (list, tuple)):
        return "array"
    if isinstance(v, dict):
        return "object"
    return "string"


def _qs(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    return str(v)


def _param_names(op: dict, where: str) -> list[str]:
    return [
        p["name"] for p in op["parameters"]
        if isinstance(p, dict) and "$ref" not in p and p.get("in") == where
        and isinstance(p.get("name"), str) and p["name"]
    ]


def endpoint_urls(spec: dict, spec_url: str | None = None, fuzzable: bool = False) -> list[str]:
    """Build scannable endpoint URLs from a spec.

    Default: concrete URLs (path params -> 1, query params -> sample value).
    ``fuzzable=True``: one ``{FUZZ}``-marked variant per path/query param, for
    the fuzz tool. ``spec_url`` resolves relative server URLs to absolute.
    """
    base = base_url(spec, spec_url)
    if not base:
        return []

    urls: list[str] = []
    for op in operations(spec):
        path_params = _param_names(op, "path")
        query_params = _param_names(op, "query")

        if not fuzzable:
            path = op["path"]
            for pp in path_params:
                path = path.replace("{" + pp + "}", "1")
            query = {qp: "1" for qp in query_params}
            urls.append(base + path + ("?" + urlencode(query) if query else ""))
            continue

        for pp in path_params:  # one {FUZZ} per path param
            path = op["path"]
            for other in path_params:
                path = path.replace("{" + other + "}", "{FUZZ}" if other == pp else "1")
            urls.append(base + path)
        sample_path = op["path"]
        for pp in path_params:
            sample_path = sample_path.replace("{" + pp + "}", "1")
        for qp in query_params:  # one {FUZZ} per query param
            query = {o: ("{FUZZ}" if o == qp else "test") for o in query_params}
            # safe="{}" keeps the {FUZZ} marker literal (not %7BFUZZ%7D) so the fuzz
            # tool sees it as a marker and injects only this param, matching how the
            # path-param variants above emit a raw {FUZZ}.
            urls.append(base + sample_path + "?" + urlencode(query, safe="{}"))

    seen: list[str] = []
    for url in urls:
        if url not in seen:
            seen.append(url)
    return seen
