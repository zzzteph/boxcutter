"""Run workflows defined in YAML.

A YAML workflow is a list of ``steps``. Values flow through named variables
referenced as ``${name | filter | ...}``. A step captures its output with
``save: <var>`` (re-using a var name merges into it). A tool that produces
findings has each finding source-tagged automatically when saved. The top-level
``output: <var>`` declares which variable the workflow returns - conventionally
``findings`` for scan workflows, or a data var like ``hosts`` for recon. A step
with no ``save:`` runs for its side effects and its output is dropped.

To run step(s) per item in a list there is one construct: ``for_each`` with a
nested ``do:`` block (the item becomes each sub-step's target).

Step keys:
  tool:     <tool name>           run a boxcutter tool
  target:   <ref|literal>         what to run on, e.g. ${target} or ${item}
  args:     "<extra cli flags>"   appended to the tool invocation
  save:     <var>                 capture this step's output into <var> (merges)
  set:      <var>                 like save, but OVERWRITES <var> - use for a
                                  per-iteration scratch/probe var inside a for_each
  when:     <ref>                 run this step only if <ref> resolves non-empty
  unless:   <ref>                 run this step only if <ref> resolves empty
  pick:     <field[.field]>       extract a field from object output before saving
  select:   <ref>                 save a list produced purely by filtering
  alive:    <ref>                 save the hosts that resolve (dnsx)
  workflow: <name>                run another workflow
  for_each: <ref> + do: [steps]   run nested steps per item; the current item is
                                  ${<list>.item}, e.g. for_each ${live} -> ${live.item}
  repeat:   <ref> + do: [steps]   re-run the nested steps until <ref> stops growing (a
                  [+ max: N]      fixpoint) or N rounds (default 3, max 10) - recursion,
                                  e.g. discover hosts -> find more -> rediscover
Top-level ``output: <var>`` names the variable to emit (default: nothing).

Filters (piped with ``|`` inside ``${...}``): plain ``name`` filters (see
``filters.FILTERS``) and parametric ``name:arg`` filters (``filters.PARAM_FILTERS``,
e.g. ``${findings | class:sql}`` / ``${findings | not-class:sql}``) that select
findings by vulnerability class - handy in a ``when:``/``unless:`` guard.
"""

from __future__ import annotations

import json
import os
import pathlib
import shlex

from ..core import scope
from ..core.envelope import (
    debug_logger,
    dedupe,
    output_result,
    print_live_findings,
    set_output_kind,
)
from ..tools.registry import BY_NAME
from ._common import call, call_env, finding, run_workflow
from .filters import FILTERS, PARAM_FILTERS


class YamlWorkflow:
    """Adapter that makes a parsed YAML spec look like a workflow module."""

    def __init__(self, spec: dict) -> None:
        self.spec = spec
        self.NAME = spec["name"]
        self.HELP = spec.get("help", f"YAML workflow: {self.NAME}")

    def add_arguments(self, parser) -> None:
        parser.add_argument("target", help=self.spec.get("input", "target"))

    def run(self, args) -> int:
        return run_spec(self.spec, args)


def run_spec(spec: dict, args) -> int:
    dbg = debug_logger(getattr(args, "steps", False) or getattr(args, "debug", False))
    input_name = spec.get("input", "target")
    value = args.target.strip()
    variables: dict[str, object] = {input_name: value, "_target": value}
    # Scope: every saved URL/host/finding is kept within these base domains (see _save). Fixed for the whole
    # run - a for_each item never widens it - so a crawl's third-party hits are dropped, not scanned.
    variables["_scope"] = _scope_bases(args, value)

    for step in spec.get("steps", []):
        _run_step(step, variables, args, dbg)

    # --dump: write the full state - every saved step var (live, urls, params,
    # findings, ...) - to one JSON object, for analysis/debugging. Only the
    # outermost run sets it (sub-workflows get no `dump`), so it's written once.
    dump = getattr(args, "dump", None)
    if dump:
        # Saved vars only - drop internals (_target) and for_each loop items
        # (named "<list>.item"), which are iteration state, not saved data.
        snapshot = {k: v for k, v in variables.items()
                    if not k.startswith("_") and ".item" not in k}
        with open(dump, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, ensure_ascii=False, indent=2)
        dbg(f"dumped {len(snapshot)} var(s) to {dump}")

    # `output:` names the variable to emit (bare name or ${name}). The emitted
    # envelope kind mirrors what the workflow returns.
    out = spec.get("output")
    if out:
        ref = str(out) if str(out).startswith("${") else "${" + str(out) + "}"
        result = _resolve_list(ref, variables)
        if str(out) in ("findings", "report"):
            kind = "findings"
        elif all(isinstance(x, str) for x in result):
            kind = "urls"
        else:
            kind = "items"
    else:
        result, kind = [], "items"
    set_output_kind(kind)
    dbg(f"{len(result)} result(s) [{kind}]")
    output_result(result, args.output)
    return 0


def _truthy(ref, variables: dict) -> bool:
    """A ``when:``/``unless:`` guard passes when ``ref`` resolves to something
    non-empty: a non-empty list, or a single non-empty/non-zero scalar. An unset
    variable or an empty list is false."""
    items = _resolve_list(ref, variables)
    if not items:
        return False
    if len(items) == 1:
        v = items[0]
        return v.strip() != "" if isinstance(v, str) else bool(v)
    return True


def _guard_label(step: dict) -> str:
    return str(step.get("tool") or step.get("workflow") or step.get("select") or "step")


def _passes_guard(step: dict, variables: dict, dbg) -> bool:
    if "when" in step and not _truthy(step["when"], variables):
        dbg(f"skip (when not met): {_guard_label(step)}")
        return False
    if "unless" in step and _truthy(step["unless"], variables):
        dbg(f"skip (unless met): {_guard_label(step)}")
        return False
    return True


def _emit_box_count(step: dict, variables: dict, dbg) -> None:
    """After a box runs, log how many results it produced (+ a few samples) — visible in the live/per-box log so
    you can see what each step found. Reads the box's save var; skips the shared ``findings`` var (its count is
    cumulative across boxes and findings already stream via --show-findings)."""
    var = step.get("save") or step.get("set")
    if not var and step.get("do"):
        d0 = step["do"][0] if step["do"] else {}
        var = d0.get("save") or d0.get("set")
    if not var or var == "findings":
        return
    val = variables.get(var)
    if not isinstance(val, list):
        return
    label = step.get("tool") or (step.get("do") or [{}])[0].get("tool") or "step"
    sample = ", ".join(str(x) for x in val[:5] if isinstance(x, str))
    msg = f"{label}: produced {len(val)} result(s)"
    if sample:
        msg += f" — {sample}" + (" …" if len(val) > 5 else "")
    dbg(msg)


def _step_event(dbg, phase: str, node: str, step: dict) -> None:
    """Emit a machine-readable box boundary so a live viewer can light up which box is running. A UI-built
    workflow tags each top-level step with its graph box id (``node``); this prints ``[[bc:step start <id>
    <label>]]`` / ``end`` to stderr (via dbg, i.e. only under --steps/--debug, which the server always passes for
    a workflow). Plain CLI runs without --steps simply don't emit it."""
    label = step.get("tool") or (step.get("do") or [{}])[0].get("tool") or ("flow" if "select" in step else "step")
    dbg(f"[[bc:step {phase} {node} {label}]]")


def _run_step(step: dict, variables: dict, args, dbg) -> None:
    if not _passes_guard(step, variables, dbg):
        return
    node = step.get("node")
    if node:
        _step_event(dbg, "start", node, step)
    try:
        _run_step_body(step, variables, args, dbg)
    finally:
        if node:
            _emit_box_count(step, variables, dbg)       # "<tool>: produced N result(s)" — attributed to this box
            _step_event(dbg, "end", node, step)


def _run_step_body(step: dict, variables: dict, args, dbg) -> None:
    if "for_each" in step:
        # Run the nested do: steps once per item. The current item is exposed as
        # ${<list>.item} - named after the list being iterated, so it's clear
        # where it came from and nested loops don't collide.
        var = _loop_var(step["for_each"])
        outer_target = variables.get("_target")
        outer_item = variables.get(var)
        for item in _resolve_list(step["for_each"], variables):
            variables["_target"] = item
            variables[var] = item
            for sub in step.get("do", []):
                _run_step(sub, variables, args, dbg)
        variables["_target"] = outer_target
        variables[var] = outer_item
        return

    if "repeat" in step:
        # RECURSION: re-run the nested do: steps until the watched list stops growing (a fixpoint) or `max`
        # rounds, whichever comes first - e.g. discover hosts -> find endpoints -> discover more hosts ->
        # rediscover. `save` merges+dedups so the set only grows and converges; the scope guard on every save
        # keeps new discoveries in-scope; `max` (clamped 1..10) hard-bounds it so the loop always terminates.
        do = step.get("do", [])
        try:
            rounds = int(step.get("max", 3))
        except (TypeError, ValueError):
            rounds = 3
        rounds = max(1, min(rounds, 10))
        for r in range(rounds):
            before = len(_resolve_list(step["repeat"], variables))
            for sub in do:
                _run_step(sub, variables, args, dbg)
            after = len(_resolve_list(step["repeat"], variables))
            dbg(f"repeat round {r + 1}/{rounds}: {before} -> {after} item(s)")
            if after <= before:                         # no new items this round -> stable, stop
                break
        return

    if "select" in step:
        _store(step, variables, _resolve_list(step["select"], variables))
        return

    if "alive" in step:
        _run_alive(step, variables, args, dbg)
        return

    if "workflow" in step:
        _run_subworkflow(step, variables, args, dbg)
        return

    if "tool" not in step:
        return

    module = BY_NAME.get(step["tool"])
    if module is None:
        dbg(f"unknown tool '{step['tool']}', skipping")
        return

    extra = shlex.split(str(step.get("args", "")))
    # `flags:` passes object-item fields to the tool as CLEAN argv tokens (no shell parsing), so a captured
    # method/body/content-type survives quoting - e.g. flags: {--method: ${posts.item.method}, --data: ...}
    for flag, ref in (step.get("flags") or {}).items():
        val = _resolve_scalar(ref, variables)
        if val not in (None, ""):
            extra += [str(flag), str(val)]
    kind = getattr(module, "KIND", "items")  # findings | urls | items
    collected: list = []
    for target in _targets(step, variables):
        dbg(f"{step['tool']} {target}")
        url = target if isinstance(target, str) and target.startswith("http") else None
        for item in call(module, [target, *extra], args, dbg):
            if kind == "findings" and isinstance(item, dict):
                collected.append(finding(step["tool"], item, url))  # source-tagged
            else:
                collected.append(item)

    # --show-findings: stream this step's findings to stderr as it ends, so a long
    # run shows results live instead of only at the end. stdout stays untouched.
    if kind == "findings" and collected and getattr(args, "show_findings", False):
        print_live_findings(collected)

    if "save" in step or "set" in step:
        if kind != "findings" and step.get("pick"):
            collected = _pick(collected, step["pick"])
        _store(step, variables, collected)


def _run_alive(step: dict, variables: dict, args, dbg) -> None:
    """Keep the hosts that resolve (as given: dnsx answers with the cleaned name - lowercase, no trailing dot or
    port - so that is what its lines are compared with). A host dnsx could not check (the resolver refused,
    failed or never answered, or dnsx itself failed) is kept too: unknown is not 'does not resolve', and dropping
    it would silently shrink the scan during a DNS outage."""
    from ..tools.dnsx import hostname
    dnsx = BY_NAME.get("dnsx")
    keep: list[str] = []
    for host in _resolve_list(step["alive"], variables):
        dbg(f"dnsx {host}")
        if not dnsx:
            keep.append(host)
            continue
        name = hostname(str(host))
        if not name:
            dbg(f"  {host!r} is not a hostname; dropped")
            continue
        env = call_env(dnsx, [host], args)
        lines = env.get("data") if isinstance(env.get("data"), list) else []
        if any(isinstance(line, str) and line.split() and hostname(line.split()[0]) == name for line in lines):
            keep.append(host)
        elif env.get("error"):
            dbg(f"  dnsx could not check {host} ({str(env['error'])[:160]}); kept")
            keep.append(host)
    _store(step, variables, keep)


def _run_subworkflow(step: dict, variables: dict, args, dbg) -> None:
    from . import WORKFLOWS  # lazy import to avoid a load-time cycle

    sub = {w.NAME: w for w in WORKFLOWS}.get(step["workflow"])
    if sub is None:
        dbg(f"unknown workflow '{step['workflow']}', skipping")
        return

    collected: list = []
    for target in _targets(step, variables):
        dbg(f"workflow {step['workflow']} {target}")
        collected.extend(run_workflow(sub, target, args))  # already source-tagged

    if "save" in step or "set" in step:
        if step.get("pick"):
            collected = _pick(collected, step["pick"])
        _store(step, variables, collected)


def _targets(step: dict, variables: dict) -> list:
    # A step runs on a single value: its `target:`, or - inside a for_each - the
    # current loop item. Iterating a list is always done with for_each/do.
    if "target" in step:
        val = _resolve_scalar(step["target"], variables)     # handles ${x} and ${x.item.field}
        if isinstance(val, str):
            return [val] if val else [""]
        if isinstance(val, dict):
            return [""]                                       # a dict item needs field access (${x.item.field})
        items = _resolve_list(step["target"], variables)      # a list ref (e.g. ${urls | params}) keeps old behavior
        return items[:1] if items else [""]
    return [variables["_target"]]


def _loop_var(ref) -> str:
    """Loop-item variable for a for_each ref: ``${live | js}`` -> ``live.item``."""
    base = "loop"
    if isinstance(ref, str) and ref.startswith("${") and ref.endswith("}"):
        base = ref[2:-1].split("|")[0].strip() or "loop"
    return f"{base}.item"


def _resolve_list(ref, variables: dict) -> list:
    """Resolve ``${name | filter | ...}`` (or a literal) to a list."""
    if not (isinstance(ref, str) and ref.startswith("${") and ref.endswith("}")):
        return [ref]
    parts = [p.strip() for p in ref[2:-1].split("|")]
    value = variables.get(parts[0], [])
    items = list(value) if isinstance(value, list) else [value]
    for name in parts[1:]:
        if ":" in name:                         # parametric filter, e.g. class:sql
            fname, arg = name.split(":", 1)
            pf = PARAM_FILTERS.get(fname.strip())
            if pf is not None:
                items = pf(arg.strip(), items)
            continue
        f = FILTERS.get(name)
        if f is not None:
            items = f(items)
    return items


def _resolve_scalar(ref, variables: dict):
    """Resolve ``${name}`` or ``${name.field.field}`` (dot access into an object item) to a single value.
    A non-``${}`` ref is returned as-is. Used for a step's ``target`` and for ``flags:`` values, where one
    value is wanted, not a list, e.g. ``${posts.item.url}`` / ``${posts.item.method}``. Loop-item vars are
    named ``<list>.item`` (a dot in the name), so the LONGEST variable-name prefix wins, the rest is field
    access into the (dict) item."""
    if not (isinstance(ref, str) and ref.startswith("${") and ref.endswith("}")):
        return ref
    tokens = ref[2:-1].split("|")[0].strip().split(".")
    for i in range(len(tokens), 0, -1):
        key = ".".join(tokens[:i])
        if key in variables:
            val = variables[key]
            for field in tokens[i:]:
                val = val.get(field, "") if isinstance(val, dict) else ""
            return val
    return ""


def _pick(items: list, path: str) -> list:
    cur = items
    for key in path.split("."):
        nxt: list = []
        for item in cur:
            if isinstance(item, dict) and key in item:
                value = item[key]
                nxt.extend(value) if isinstance(value, list) else nxt.append(value)
        cur = nxt
    return cur


def _scope_bases(args, target: str) -> list:
    """Resolve the run's in-scope base domains: --no-scope disables it ([]), --scope sets explicit domains,
    else the target's own registrable domain."""
    if getattr(args, "no_scope", False):
        return []
    explicit = getattr(args, "scope", None)
    if explicit:
        return [h for h in (scope.host_of(d) for d in str(explicit).split(",")) if h]
    return scope.scope_bases(target)


def _in_scope_item(item, bases: list) -> bool:
    """A string is scoped by itself; an object (a finding, a harvest corpus entry) by its ``url`` field.
    Anything without a host (a non-URL string, an object with no url) is kept."""
    if isinstance(item, str):
        return scope.in_scope(item, bases)
    if isinstance(item, dict):
        url = item.get("url")
        return scope.in_scope(url, bases) if isinstance(url, str) and url else True
    return True


def _store(step: dict, variables: dict, result: list) -> None:
    """Persist a step's output. ``set:`` OVERWRITES the target var; ``save:``
    MERGES into it (the default). A step with neither stores nothing."""
    key = "set" if "set" in step else "save"
    if key not in step:
        return
    name = step[key]
    bases = variables.get("_scope") or []
    if bases:
        result = [x for x in result if _in_scope_item(x, bases)]
    prev = [] if key == "set" else list(variables.get(name, []))
    combined = prev + list(result)
    if combined and all(isinstance(x, str) for x in combined):
        combined = dedupe(combined)
    variables[name] = combined


def load_specs() -> list[YamlWorkflow]:
    """Load YAML workflows from the built-in library and an optional user dir
    (env ``BOXCUTTER_WORKFLOWS``). Returns [] if PyYAML isn't installed."""
    try:
        import yaml  # type: ignore
    except ImportError:
        return []

    dirs = [pathlib.Path(__file__).parent / "library"]
    user_dir = os.environ.get("BOXCUTTER_WORKFLOWS")
    if user_dir:
        dirs.append(pathlib.Path(user_dir))

    # Keyed by name so a user spec overrides a built-in of the same name (the
    # user dir is loaded last); new names are simply added.
    by_name: dict[str, YamlWorkflow] = {}
    for directory in dirs:
        if not directory.is_dir():
            continue
        for path in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
            try:
                spec = yaml.safe_load(path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                continue
            if isinstance(spec, dict) and spec.get("name") and isinstance(spec.get("steps"), list):
                by_name[spec["name"]] = YamlWorkflow(spec)
    return list(by_name.values())
