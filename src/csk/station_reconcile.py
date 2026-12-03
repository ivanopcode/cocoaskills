"""Operator decisions for ambiguous inputs. All mutations run on the station dispatcher."""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, Callable

from .station_store import Record, database, fields, log, name, require, state


def inspect(path: Path) -> Record:
    with database(path) as db:
        rows=db.execute("SELECT id,mode,attempt FROM items WHERE state='unknown' ORDER BY arrived,id LIMIT 100")
        return {"unknown":[dict(row) for row in rows],"paused":state(db,"paused")=="1"}


def decide(path: Path, request: Record, status: Callable[[], str]) -> Record:
    fields(request,"op id attempt outcome evidence checked")
    ident, evidence=name(request["id"]),name(request["evidence"])
    attempt,outcome=request["attempt"],request["outcome"]
    require(type(attempt) is int and attempt>=0 and outcome in ("applied","retry") and
            request["checked"] is True,"station_reconcile_confirmation_required")
    with database(path) as db:
        require(state(db,"paused")=="1","station_reconcile_pause_required")
    require(status()=="idle","station_reconcile_idle_unconfirmed")
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        require(state(db,"paused")=="1","station_reconcile_pause_required")
        row=db.execute("SELECT state,mode,attempt FROM items WHERE id=?",(ident,)).fetchone()
        require(row is not None,"station_mail_unknown_item")
        require(row["attempt"]==attempt,"station_reconcile_attempt_conflict")
        require(row["state"]=="unknown","station_reconcile_state_conflict")
        require(outcome!="retry" or row["mode"]=="next_turn","station_reconcile_mode_unsupported")
        target="queued" if outcome=="retry" else "applied"
        changed=db.execute("UPDATE items SET state=?,arrived=? WHERE id=? AND attempt=? AND state='unknown'",
                           (target,time.time(),ident,attempt)).rowcount
        require(changed==1,"station_reconcile_attempt_conflict")
        log(db,"reconcile",json.dumps({"id":ident,"attempt":attempt,"decision":outcome,"evidence":evidence}))
        return {"id":ident,"state":target,"attempt":attempt,"paused":True}
