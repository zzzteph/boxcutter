"""Result ingestion: turning a finished job's envelope into findings, discovered items and next-stage jobs.

A scanner's result post only STORES the envelope (job status ``saving``) and returns at once; this module's single
background worker then processes saved results in order. That keeps the post fast no matter how big a result is
(a web-archive job can return thousands of URLs that fan out into thousands of jobs) and keeps the heavy writes in
one place, so a burst of results can never exhaust the database connections and make posts time out. A job only
becomes ``done`` once its items have been handed to the next stages, so a scan never looks finished too early.

Saved results survive a restart: the worker picks up every ``saving`` job when the server starts."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import update
from sqlmodel import Session, select

from .activity import log_activity
from .config import settings
from .db import engine
from .diff import is_issue, item_value, upsert_finding, upsert_items
from .models import Job, Scan, Target
from .notify import notify_findings
from .pipeline import children, expand, is_sql_finding, lead_item
from .queue import cancel_if_stopped, load_plan, maybe_finish_scan, on_scan_done, plan_lock, promote_items

_WAKE = threading.Event()
_STARTED = False
_BATCH = 50


def wake() -> None:
    """A result was saved: process it now instead of on the next poll."""
    _WAKE.set()


def ingest_job(session: Session, job: Job) -> None:
    """Process one saved result: findings, items (listed as assets and handed to the next stages), job status."""
    # a run starting meanwhile may move stage indexes (queue.start_run): read the job's stage and write
    # everything that carries it under the same lock. The commit ends the read snapshot taken before the lock
    # (MySQL's REPEATABLE READ would otherwise keep showing the pre-remap row).
    session.commit()                                # never wait for the lock inside a write transaction
    with plan_lock(job.scan_id):
        session.commit()
        session.refresh(job)
        if job.status != "saving":                  # a new run cancelled it while we waited: its result is stale
            job.result_json = ""
            session.add(job)
            session.commit()
            return
        try:
            payload = json.loads(job.result_json or "{}") or {}
        except Exception:  # noqa: BLE001
            payload = {}
        error = payload.get("error")
        env = payload.get("envelope") or {}
        if not error and isinstance(env, dict) and env.get("success") is False:
            error = str(env.get("error") or "the tool reported a failure")[:500]   # it could not check the target
        scan = session.get(Scan, job.scan_id)
        target = session.get(Target, job.target_id)
        if scan is None or target is None:
            job.status, job.result_json = "cancelled", ""
            session.add(job)
            session.commit()
            return
        plan = load_plan(scan)
        if not 0 <= job.stage < len(plan):          # its step is gone (orphaned by a remap): nothing to file it under
            job.status, job.result_json = "cancelled", ""
            session.add(job)
            session.commit()
            return
        stage = plan[job.stage]
        kind = stage.get("kind", "")
        env_kind = str(env.get("kind") or "") if isinstance(env, dict) else ""
        new_findings: list[dict] = []
        produced: list = []
        items: list[tuple] = []
        # a step wired into a sql-leads step: its SQL-injection hits are only leads - not reported here, but
        # handed on to be re-tested (that step's verdict is what lands in findings)
        leads_wanted = any(plan[c].get("input") == "sql-leads" for c in children(plan, job.stage))
        lead_sent = False
        for f in (env.get("data") or []) if isinstance(env, dict) else []:
            # a tool that reports findings -> issues; anything else (urls / hosts / request objects) -> items that
            # are listed in the scan's Assets AND flow into the next pipeline stage(s)
            as_finding = (env_kind == "findings") if env_kind else (isinstance(f, dict) and is_issue(f))
            if as_finding and leads_wanted and is_sql_finding(f):
                if not lead_sent:
                    try:
                        targs = json.loads(target.args_json or "[]") or []
                    except Exception:  # noqa: BLE001
                        targs = []
                    produced.append(lead_item(target.value, targs))
                    lead_sent = True
                continue
            if as_finding and isinstance(f, dict) and is_issue(f):
                _, created = upsert_finding(session, job.scan_id, kind, target.value, f, run_no=job.run_no,
                                            stage=job.stage)
                if created:
                    new_findings.append({"severity": str(f.get("severity", "info")).title(),
                                         "title": str(f.get("title", ""))[:200], "url": str(f.get("url", "")),
                                         "target": target.value})
                continue
            for it in expand(f):
                value = item_value(it)
                if not value:
                    continue
                produced.append(it)
                items.append((value, str(it.get("title", ""))[:400] if isinstance(it, dict) else "",
                              str(it.get("cls", ""))[:120] if isinstance(it, dict) else ""))
        upsert_items(session, job.scan_id, kind, target.value, items, run_no=job.run_no, stage=job.stage)
        session.commit()
        # fan the produced items out BEFORE this job is marked done, so the scan can never look "drained" while
        # its next stage is still being enqueued
        promote_items(session, scan, job.stage, produced)

        # retry a failed job up to the cap, else mark it failed. Only from 'saving': a stop or a new run may have
        # cancelled it since it was read, and that must not be overwritten.
        vals: dict = {"error": error, "result_json": ""}
        if error:
            vals["status"] = "pending" if job.attempts < settings.job_max_attempts else "failed"
            if vals["status"] == "pending":
                vals["runner_id"] = None
        else:
            vals["status"] = "done"
        attempts, runner_id = job.attempts, job.runner_id   # as of this attempt: a scanner may re-claim it below
        res = session.execute(update(Job).where(Job.id == job.id, Job.status == "saving").values(**vals))
        session.commit()
        # a Stop takes no lock, so it may have cancelled the scan's jobs before the fan-out above was inserted
        # (a Stop still committing cancels them itself, once committed)
        cancel_if_stopped(session, job.scan_id)
        if res.rowcount != 1:                       # cancelled meanwhile (scan stopped / re-run / deleted)
            session.execute(update(Job).where(Job.id == job.id).values(result_json=""))
            session.commit()
            return
        session.refresh(job)
        # what this ingest wrote - unless a Stop cancelled it just now. Not the status read back: a requeued job
        # may already be claimed again.
        wrote = "cancelled" if job.status == "cancelled" else vals["status"]

    if error:
        if wrote == "pending":
            log_activity(session, "job_retry", f"{target.value} failed — retrying (attempt {attempts})",
                         scan_id=job.scan_id, runner_id=runner_id, severity="warn")
        elif wrote == "failed":
            log_activity(session, "job_failed", f"{target.value} failed after {attempts} attempts",
                         scan_id=job.scan_id, severity="warn")
    for f in new_findings:
        if f["severity"] == "Critical":
            log_activity(session, "new_critical", f"Critical: {f['title']} on {f['target']}",
                         scan_id=job.scan_id, severity="critical")
    if new_findings:
        notify_findings(session, scan.name, new_findings)
    if rn := maybe_finish_scan(session, job.scan_id):
        on_scan_done(session, session.get(Scan, job.scan_id), rn)


def ingest_pending(limit: int = _BATCH) -> int:
    """Process up to `limit` saved results, oldest first. Returns how many were processed."""
    with Session(engine) as session:
        ids = list(session.exec(select(Job.id).where(Job.status == "saving").order_by(Job.id).limit(limit)).all())
    n = 0
    for jid in ids:
        with Session(engine) as session:
            job = session.get(Job, jid)
            if job is None or job.status != "saving":
                continue
            try:
                ingest_job(session, job)
            except Exception as e:  # noqa: BLE001 - one bad result must never stall the others
                session.rollback()
                job = session.get(Job, jid)
                if job is not None and session.execute(update(Job).where(Job.id == jid, Job.status == "saving").values(
                        status="failed", result_json="", error=f"could not process the result: {str(e)[:300]}",
                        finished_at=job.finished_at or datetime.now(timezone.utc))).rowcount == 1:
                    session.commit()
                    session.refresh(job)
                    log_activity(session, "job_failed", f"Could not process a result of job #{jid}: {str(e)[:200]}",
                                 scan_id=job.scan_id, severity="warn")
                    if rn := maybe_finish_scan(session, job.scan_id):
                        on_scan_done(session, session.get(Scan, job.scan_id), rn)
        n += 1
    return n


def _loop() -> None:
    while True:
        try:
            if ingest_pending():
                continue                            # more may be waiting: keep going without sleeping
        except Exception:  # noqa: BLE001 - the worker must never die
            time.sleep(1.0)
        _WAKE.wait(1.0)
        _WAKE.clear()


def start() -> None:
    """Start the single ingestion worker (idempotent)."""
    global _STARTED
    if _STARTED:
        return
    _STARTED = True
    threading.Thread(target=_loop, name="ingest", daemon=True).start()
