"""The DB-backed job queue and the pipeline engine.

No broker: the jobs table IS the queue. The claim spreads work across running scans (fair sharing) and uses a
compare-and-swap UPDATE so two agents never grab the same job (works on SQLite, Postgres and MySQL).

Every scan runs a stage plan (see pipeline.py). A run starts by enqueueing the stages that read the scan's own
targets. Then results STREAM: as soon as any job finishes, the items it produced are filtered for each stage
that reads from it, turned into that stage's targets and enqueued - so downstream work starts while upstream
work is still running, and every scanner picks up its share. A run is done when nothing is left unfinished."""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, update
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, select

from .activity import log_activity
from .cron import CronError, next_runs
from .config import settings
from .models import Finding, Job, Runner, Scan, ScanItem, Scheduler, Target, Template
from .pipeline import ORPHAN, SEED, PlanError, build_plan, children, select_targets, stage_map
from .window import is_open, parse as parse_window

_INFLIGHT = ("claimed", "running")
_UNFINISHED = ("pending", "claimed", "running", "saving")
_CHUNK = 1000
# Promotion reads "which targets does this stage already have" and then inserts the rest. The server runs as
# ONE process, so a lock makes that read-then-insert atomic across concurrent result posts.
_PROMOTE_LOCK = threading.RLock()


def dedup_key(scan_id: int, target_id: int, run_no: int, stage: int) -> str:
    return hashlib.sha256(f"{scan_id}|{target_id}|{run_no}|{stage}".encode()).hexdigest()


def load_plan(scan: Scan) -> list[dict]:
    try:
        plan = json.loads(scan.plan_json or "[]")
        return plan if isinstance(plan, list) else []
    except Exception:  # noqa: BLE001
        return []


# ---- enqueue ------------------------------------------------------------------------------------------------
def _enqueue_ids(session: Session, scan: Scan, stage: int, target_ids: list[int]) -> int:
    """One pending job per target for (this run, this stage); idempotent via the unique dedup key."""
    if not target_ids:
        return 0
    created = datetime.now(timezone.utc)
    n = 0
    for i in range(0, len(target_ids), _CHUNK):
        chunk = target_ids[i:i + _CHUNK]
        keys = {tid: dedup_key(scan.id, tid, scan.run_no, stage) for tid in chunk}
        existing = set(session.exec(select(Job.dedup_key).where(Job.dedup_key.in_(list(keys.values())))).all())
        rows = [{"scan_id": scan.id, "target_id": tid, "run_no": scan.run_no, "stage": stage,
                 "dedup_key": k, "token": uuid.uuid4().hex, "status": "pending", "attempts": 0,
                 "argv_json": "[]", "output": "", "created_at": created}
                for tid, k in keys.items() if k not in existing]
        if rows:
            session.bulk_insert_mappings(Job, rows)
            session.flush()                      # the caller commits once for the whole fan-out
            n += len(rows)
    return n


def _ensure_targets(session: Session, scan_id: int, stage: int, triples: list,
                    new_keys: set | None = None) -> list[int]:
    """Make sure each (value, key, args, ...) exists as a Target of `stage`; return their ids (existing + new).
    Keys inserted by this call are added to `new_keys` when given."""
    ids: list[int] = []
    for i in range(0, len(triples), _CHUNK):
        chunk = triples[i:i + _CHUNK]
        keys = [t[1] for t in chunk]
        have = dict(session.exec(select(Target.key, Target.id).where(
            Target.scan_id == scan_id, Target.stage == stage, Target.key.in_(keys))).all())
        new = [{"scan_id": scan_id, "stage": stage, "value": t[0], "key": t[1],
                "args_json": json.dumps(t[2]) if t[2] else ""} for t in chunk if t[1] not in have]
        if new:
            session.bulk_insert_mappings(Target, new)
            session.flush()
            if new_keys is not None:
                new_keys.update(r["key"] for r in new)
            have = dict(session.exec(select(Target.key, Target.id).where(
                Target.scan_id == scan_id, Target.stage == stage, Target.key.in_(keys))).all())
        ids.extend(have[k] for k in keys if k in have)
    return ids


def _feed(session: Session, scan: Scan, plan: list[dict], stage: int, items: list) -> int:
    """Hand `items` to one stage. A normal stage gets one pending job per new target; a MERGE stage runs no
    job - every item it has not seen yet this run is passed straight on to the stages after it."""
    st = plan[stage]
    if st.get("kind") == "merge":
        quads = select_targets(st.get("input", "all"), items, with_items=True)
        if not quads:
            return 0
        fresh: set = set()
        _ensure_targets(session, scan.id, stage, quads, fresh)
        out = [q[3] for q in quads if q[1] in fresh]
        n = 0
        if out:
            for child in children(plan, stage):
                n += _feed(session, scan, plan, child, out)
        return n
    triples = select_targets(st.get("input", "all"), items)
    if not triples:
        return 0
    return _enqueue_ids(session, scan, stage, _ensure_targets(session, scan.id, stage, triples))


_SEED_WINDOW = 5000


def _seed_windows(session: Session, scan_id: int, only_ids: list[int] | None = None):
    """Yield the scan's own targets as [(id, value)] windows (keyset pagination: bounded memory for huge lists)."""
    if only_ids is not None:
        for i in range(0, len(only_ids), _SEED_WINDOW):
            rows = list(session.exec(select(Target.id, Target.value).where(
                Target.id.in_(only_ids[i:i + _SEED_WINDOW])).order_by(Target.id)).all())
            if rows:
                yield rows
        return
    last = 0
    while True:
        rows = list(session.exec(select(Target.id, Target.value).where(
            Target.scan_id == scan_id, Target.stage == SEED, Target.id > last)
            .order_by(Target.id).limit(_SEED_WINDOW)).all())
        if not rows:
            return
        yield rows
        last = rows[-1][0]


def enqueue_entry_stages(session: Session, scan: Scan, only_seed_ids: list[int] | None = None) -> int:
    """Enqueue every stage that reads the scan's own targets. A stage whose input is 'all' runs on the seed
    rows directly; any other input filters/reshapes them into that stage's own targets first."""
    plan = load_plan(scan)
    entry = [(i, st) for i, st in enumerate(plan) if SEED in st.get("from", [])]
    n = 0
    with _PROMOTE_LOCK:
        for seeds in _seed_windows(session, scan.id, only_seed_ids):
            for i, st in entry:
                if st.get("input", "all") == "all" and st.get("kind") != "merge":
                    n += _enqueue_ids(session, scan, i, [tid for tid, _ in seeds])
                else:
                    n += _feed(session, scan, plan, i, [v for _, v in seeds])
            session.commit()
    return n


def promote_items(session: Session, scan: Scan, stage: int, items: list) -> int:
    """Feed what one finished job (at `stage`) produced into every stage that reads from it."""
    if not items or scan.status not in ("running", "paused"):
        return 0
    plan = load_plan(scan)
    n = 0
    with _PROMOTE_LOCK:
        for child in children(plan, stage):
            n += _feed(session, scan, plan, child, items)
        session.commit()                         # one transaction for the whole fan-out of this result
    return n


# ---- run lifecycle ------------------------------------------------------------------------------------------
# One lock per scan, held while a run starts (stage indexes may be remapped) and while a result is written with
# its job's stage: a result read before a remap and written after it would land on whatever step now has the old
# index. Per scan, so a big result of one scan never holds up starting another.
_PLAN_LOCKS: dict = {}
_PLAN_LOCKS_GUARD = threading.Lock()


def plan_lock(scan_id: int) -> threading.RLock:
    with _PLAN_LOCKS_GUARD:
        lock = _PLAN_LOCKS.get(scan_id)
        if lock is None:
            lock = _PLAN_LOCKS[scan_id] = threading.RLock()
        return lock

_PARK = 1_000_000          # temporary offset while stage indexes are rewritten (keeps old and new apart)


def remap_stages(session: Session, scan_id: int, old: list[dict], new: list[dict]) -> None:
    """The scan's workflow changed since its last run (an upgrade edited a built-in, or the user edited theirs):
    move every stored stage index - findings, assets, fan-out targets, jobs - to where its step now sits. Rows of
    a step that no longer exists (or was edited into a different check) go to ORPHAN: kept - findings stay listed
    as 'unconfirmed', assets stay in the inventory - until a current step reports the same finding or asset
    again, which then owns it (diff.upsert_finding / upsert_items)."""
    m = stage_map(old, new)
    moves = {i: j for i, j in m.items() if i != j}
    if not moves:
        return
    for model in (Finding, ScanItem, Target, Job):
        for i, j in moves.items():
            session.execute(update(model).where(model.scan_id == scan_id, model.stage == i)
                            .values(stage=ORPHAN if j is None else _PARK + j))
        session.execute(update(model).where(model.scan_id == scan_id, model.stage >= _PARK)
                        .values(stage=model.stage - _PARK))
    session.flush()


def start_run(session: Session, scan: Scan) -> int:
    """Start a (new) run of a scan: snapshot the current plan of its template, bump run_no, cancel anything
    left over from the previous run, and enqueue the entry stages. Returns the jobs enqueued.

    All of it under the scan's plan lock, which maybe_finish_scan takes too: between the new run number and its
    first jobs the run looks drained, and a finish check landing there would mark the new run done with every
    job still pending (nothing claims jobs of a scan that is not running). The commit first means no write
    transaction is held while waiting for the lock."""
    session.commit()
    with plan_lock(scan.id):
        _new_run(session, scan)
        n = enqueue_entry_stages(session, scan)
        if n == 0:
            maybe_finish_scan(session, scan.id)
        cancel_if_stopped(session, scan.id)
    return n


# Writers that change a scan and its jobs in one transaction lock the scan row first (a Stop, a new run, a retry):
# one order, so they queue behind each other on Postgres instead of deadlocking. FOR NO KEY UPDATE, so inserting
# jobs (a foreign-key check on the scan row) is not blocked by it. SQLite ignores it (it has one writer anyway).
SCAN_ROW_LOCK = {"key_share": True}


def _conflict(e: OperationalError) -> bool:
    """The database gave up on the transaction and asks for it to be run again: a serialization failure (a
    concurrent update under REPEATABLE READ / SERIALIZABLE) or a deadlock victim (Postgres, MySQL)."""
    o = getattr(e, "orig", None)
    code = getattr(o, "sqlstate", None)
    if code is None and o is not None and getattr(o, "args", None):
        code = o.args[0]
    return code in ("40001", "40P01", 1213)


def retry_conflicts(session: Session, fn, tries: int = 5):
    """fn() - run again (after a rollback) when the database aborts it as a conflict. Only for idempotent
    writes: Stop and its follow-up cancel must not fail because a run was being started at the same moment."""
    for i in range(tries):
        try:
            return fn()
        except OperationalError as e:
            if i + 1 == tries or not _conflict(e):
                raise
            session.rollback()


def cancel_if_stopped(session: Session, scan_id: int) -> None:
    """Stop does not wait for the plan lock (a big run's enqueue can hold it for a minute): whoever queued jobs
    under the lock calls this afterwards, so jobs queued after a Stop are cancelled like the ones before it.

    A Stop still committing is waited for: its cancel only sees jobs committed before it began, and until it
    commits the scan still reads 'running'. It locks the scan row first (stop()), so a shared lock on that row
    here returns once it is done. Nothing else is held meanwhile (the commit first): no deadlock."""
    session.commit()

    def cancel():
        session.exec(select(Scan.id).where(Scan.id == scan_id).with_for_update(read=True)).first()
        stopped = select(Scan.id).where(Scan.id == scan_id, Scan.status == "stopped").exists()
        session.execute(update(Job).where(Job.scan_id == scan_id,
                                          Job.status.in_(["pending", "claimed", "running"]), stopped)
                        .values(status="cancelled"))
        session.commit()
    retry_conflicts(session, cancel)


def _new_run(session: Session, scan: Scan) -> None:
    # The caller loaded `scan` before the lock: another start_run (a double click, the scheduler) may have
    # committed a new plan and run number since. Commit what the caller changed, end the read snapshot and reload,
    # or the stale plan would be remapped a second time onto rows already renumbered.
    session.commit()
    session.refresh(scan, with_for_update=SCAN_ROW_LOCK)
    tmpl = session.get(Template, scan.template_id) if scan.template_id else None
    if tmpl is not None:
        try:
            plan = build_plan(session, tmpl)
        except PlanError:
            plan = None                          # keep the last good plan if the template is now broken
        if plan is not None:
            old = load_plan(scan)
            if old and old != plan:
                remap_stages(session, scan.id, old, plan)
            scan.plan_json = json.dumps(plan)
        scan.template_name = tmpl.title or tmpl.name
    if not load_plan(scan):
        raise PlanError("this scan has nothing to run (its template was deleted)")
    session.execute(update(Job).where(Job.scan_id == scan.id, Job.status.in_(_UNFINISHED))
                    .values(status="cancelled"))
    # a merge de-duplicates per run: forget what it passed on last time
    merges = [i for i, st in enumerate(load_plan(scan)) if st.get("kind") == "merge"]
    if merges:
        session.execute(delete(Target).where(Target.scan_id == scan.id, Target.stage.in_(merges)))
    scan.run_no += 1
    scan.status = "running"
    scan.last_run_at = datetime.now(timezone.utc)
    scan.finished_at = None
    session.add(scan)
    session.commit()


def maybe_finish_scan(session: Session, scan_id: int) -> int:
    """A running scan with nothing unfinished in its current run is done. Returns the run number when it just
    finished (pass it to on_scan_done), else 0.

    Under the plan lock (a run being started is never seen half-made, see start_run), and as one statement: the
    check and the update cannot be split by a new run or a newly queued job."""
    session.commit()                             # no write transaction held while waiting; a fresh snapshot after
    with plan_lock(scan_id):
        session.commit()
        run_no = session.exec(select(Scan.run_no).where(Scan.id == scan_id, Scan.status == "running")).first()
        if run_no is None:
            return 0
        busy = select(Job.id).where(Job.scan_id == scan_id, Job.run_no == run_no, Job.status.in_(_UNFINISHED))
        res = session.execute(update(Scan).where(Scan.id == scan_id, Scan.status == "running",
                                                 Scan.run_no == run_no, ~busy.exists())
                              .values(status="done", finished_at=datetime.now(timezone.utc)))
        session.commit()
        return run_no if res.rowcount == 1 else 0


def on_scan_done(session: Session, scan: Scan, run_no: int) -> None:
    """Reconcile finding states for run `run_no` (as maybe_finish_scan returned it), log it and notify, once per
    run. Skipped when a new run has started since: reconciling then would judge the new run's findings by a run
    that has barely begun (and announce it as done); the new run reconciles when it finishes."""
    from .diff import reconcile_run
    from .notify import notify_scan_done
    if not run_no:
        return
    session.commit()
    with plan_lock(scan.id):
        session.commit()
        session.refresh(scan)
        if scan.status != "done" or scan.run_no != run_no:
            return
        stats = reconcile_run(session, scan.id, run_no, scan.last_run_at)
        scan.removed_last_run = stats["removed"]
        session.add(scan)
        session.commit()
    # `scan` may already belong to a newer run here (the lock is released): name the run that finished
    msg = f"Scan '{scan.name}' run #{run_no} done — {stats['new']} new, {stats['open']} still open"
    if stats["removed"]:
        msg += f", {stats['removed']} no longer found (removed)"
    if stats["unconfirmed"]:
        msg += f", {stats['unconfirmed']} could not be re-checked"
    log_activity(session, "scan_done", msg, scan_id=scan.id)
    for f in stats["removed_list"][:20]:                 # what got fixed, one line each
        log_activity(session, "finding_removed", f"No longer found: [{f['severity']}] {f['title']} on {f['target']}",
                     scan_id=scan.id)
    if len(stats["removed_list"]) > 20:
        log_activity(session, "finding_removed", f"…and {len(stats['removed_list']) - 20} more no longer found",
                     scan_id=scan.id)
    try:
        notify_scan_done(session, scan, stats, run_no)
    except Exception:  # noqa: BLE001 - notifications are best-effort
        pass


# ---- claim --------------------------------------------------------------------------------------------------
def _next_pending_job_id(session: Session):
    """Fair round-robin: among running scans inside their scan window, try the one with the fewest jobs in
    flight first (tie-broken by scan id) and take its oldest pending job. Only cheap indexed lookups - no count
    over the pending jobs, which can number in the millions."""
    now = datetime.now(timezone.utc)
    running_ids = [sid for sid, w in session.exec(select(Scan.id, Scan.window_json).where(
        Scan.status == "running")).all() if is_open(parse_window(w), now)]      # outside its window: wait
    if not running_ids:
        return None
    inflight = dict(session.exec(select(Job.scan_id, func.count()).where(
        Job.status.in_(_INFLIGHT), Job.scan_id.in_(running_ids)).group_by(Job.scan_id)).all())
    for sid in sorted(running_ids, key=lambda s: (inflight.get(s, 0), s)):
        jid = session.exec(select(Job.id).where(Job.scan_id == sid, Job.status == "pending")
                           .order_by(Job.created_at, Job.id).limit(1)).first()
        if jid is not None:
            return jid
    return None


def claim_job(session: Session, runner: Runner):
    """Claim one pending job for `runner` (compare-and-swap; retries on contention)."""
    for _ in range(6):
        job_id = _next_pending_job_id(session)
        if job_id is None:
            return None
        res = session.execute(
            update(Job).where(Job.id == job_id, Job.status == "pending")
            .values(status="claimed", runner_id=runner.id, claimed_at=datetime.now(timezone.utc),
                    attempts=Job.attempts + 1))
        session.commit()
        if res.rowcount == 1:
            return session.get(Job, job_id)
    return None


# ---- sweeper ------------------------------------------------------------------------------------------------
def _utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


def verify_jobs(session: Session) -> dict:
    """The job watchdog (every sweep): checks that every job a scanner holds is really still running, so a job
    can never hang as "running" forever.

    * its scanner went silent (no heartbeat for job_visibility_timeout) -> queued again
    * its scanner is alive but no longer lists it - it finished, but the result never arrived -> queued again
    * it has run longer than job_max_runtime -> failed (the scanner is told to stop it)

    A job that keeps failing is marked failed after job_max_attempts. Every case records the reason on the job
    and a line in Activity. Returns the counts."""
    now = datetime.now(timezone.utc)
    silent_cut = now - timedelta(seconds=settings.job_visibility_timeout)
    grace_cut = now - timedelta(seconds=90)
    max_cut = now - timedelta(seconds=settings.job_max_runtime + 600) if settings.job_max_runtime else None
    runners = {r.id: r for r in session.exec(select(Runner)).all()}
    listed: dict[int, set] = {}
    counts = {"silent": 0, "lost": 0, "timeout": 0, "failed": 0}
    scans: set[int] = set()
    for job in session.exec(select(Job).where(Job.status.in_(_INFLIGHT))).all():
        r = runners.get(job.runner_id) if job.runner_id else None
        hb, claimed = _utc(r.last_heartbeat) if r else None, _utc(job.claimed_at)
        kind = None
        if r is None or hb is None or hb < silent_cut:
            kind, reason = "silent", "its scanner went silent (no heartbeat)"
        elif max_cut is not None and claimed is not None and claimed < max_cut:
            kind, reason = "timeout", f"ran longer than the maximum job time ({settings.job_max_runtime // 60} min)"
        elif claimed is not None and claimed < grace_cut and hb > claimed + timedelta(seconds=30):
            if r.id not in listed:
                try:
                    listed[r.id] = {int(x) for x in json.loads(r.current_jobs_json or "[]")}
                except Exception:  # noqa: BLE001
                    listed[r.id] = set()
            if job.id not in listed[r.id]:
                kind, reason = "lost", "the scanner finished it but its result never arrived"
        if kind is None:
            continue
        retry = kind != "timeout" and job.attempts < settings.job_max_attempts
        vals = {"status": "pending" if retry else "failed",
                "error": reason + (" — queued again" if retry else
                                   ("" if kind == "timeout" else f" — failed after {job.attempts} attempts"))}
        if retry:
            vals["runner_id"] = None
        else:
            vals["finished_at"] = now
        # only if it is still the job we looked at: a new run may have cancelled it, or its result arrived
        same_runner = Job.runner_id.is_(None) if job.runner_id is None else Job.runner_id == job.runner_id
        res = session.execute(update(Job).where(Job.id == job.id, Job.status == job.status, same_runner)
                              .values(**vals))
        if res.rowcount != 1:
            continue
        if not retry:
            counts["failed"] += 1
        counts[kind] += 1
        scans.add(job.scan_id)
    if scans:
        session.commit()
        parts = [f"{counts['lost']} finished without their result arriving" if counts["lost"] else "",
                 f"{counts['silent']} on a scanner that went silent" if counts["silent"] else "",
                 f"{counts['timeout']} ran past the maximum job time" if counts["timeout"] else ""]
        log_activity(session, "job_watchdog", "Job watchdog: " + "; ".join(p for p in parts if p)
                     + (f" — {counts['failed']} marked failed, the rest queued again" if counts["failed"]
                        else " — queued again"), severity="warn")
        for sid in scans:
            if rn := maybe_finish_scan(session, sid):
                on_scan_done(session, session.get(Scan, sid), rn)
    return counts


def requeue_stale(session: Session) -> int:
    """Kept for callers of the old name: runs the job watchdog."""
    c = verify_jobs(session)
    return c["silent"] + c["lost"] + c["timeout"]


def reconcile_drained_scans(session: Session) -> int:
    """Safety net: finish any running scan whose jobs have all finished (e.g. the final result post crashed)."""
    n = 0
    for sid in list(session.exec(select(Scan.id).where(Scan.status == "running")).all()):
        if rn := maybe_finish_scan(session, sid):
            on_scan_done(session, session.get(Scan, sid), rn)
            n += 1
    return n


def fire_scheduler(session: Session, sch: Scheduler, now: datetime | None = None) -> int:
    """Run a scheduler's scan now (creating it on first use). Returns jobs enqueued."""
    from .routers.scans import ingest_targets           # lazy: avoid an import cycle
    now = now or datetime.now(timezone.utc)
    scan = session.get(Scan, sch.scan_id) if sch.scan_id else None
    if scan is None:
        tmpl = session.get(Template, sch.template_id)
        scan = Scan(name=sch.name, template_id=sch.template_id, scheduler_id=sch.id, status="queued",
                    template_name=(tmpl.title or tmpl.name) if tmpl else "", vars_json=sch.vars_json or "{}")
        session.add(scan)
        session.commit()
        session.refresh(scan)
        ingest_targets(session, scan.id, (sch.targets_text or "").splitlines())
        sch.scan_id = scan.id
    scan.window_json = sch.window_json or ""
    jobs = start_run(session, scan)
    sch.last_run_at = now
    sch.next_run_at = next_run(sch, now)
    session.add(sch)
    session.commit()
    log_activity(session, "scheduled_run", f"Scheduler '{sch.name}' started run #{scan.run_no} ({jobs} jobs)",
                 scan_id=scan.id)
    return jobs


def next_run(sch: Scheduler, after: datetime | None = None) -> datetime | None:
    """The scheduler's next cron tick after `after` (default now), or None if the expression is unusable."""
    try:
        return next_runs(sch.cron, sch.timezone, 1, after)[0]
    except CronError:
        return None


def run_due_schedulers(session: Session) -> int:
    """Fire every enabled scheduler that is due. Runs never stack: if the previous run is still going when the
    next tick comes, that tick is skipped (and logged) and the scheduler waits for the one after."""
    now = datetime.now(timezone.utc)
    fired = 0
    for sch in session.exec(select(Scheduler).where(Scheduler.enabled == True,  # noqa: E712
                                                    Scheduler.next_run_at <= now)).all():
        scan = session.get(Scan, sch.scan_id) if sch.scan_id else None
        if scan is not None and scan.status in ("running", "paused"):
            sch.next_run_at = next_run(sch, now)
            session.add(sch)
            session.commit()
            log_activity(session, "scheduled_run_skipped",
                         f"Scheduler '{sch.name}': skipped a run — the previous one is still {scan.status}",
                         scan_id=scan.id, severity="warn")
            continue
        try:
            fire_scheduler(session, sch, now)
            fired += 1
        except Exception as e:  # noqa: BLE001 - one bad scheduler never stops the others / the sweeper
            session.rollback()
            sch = session.get(Scheduler, sch.id)
            if sch is not None:
                sch.next_run_at = next_run(sch, now)
                session.add(sch)
                session.commit()
                log_activity(session, "scheduler_failed", f"Scheduler '{sch.name}' could not start: {e}",
                             severity="warn")
    return fired
