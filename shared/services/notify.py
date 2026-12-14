"""Tells GRC about new findings and incidents (SRS M10-03, M10-04).

A notification is saved in the same transaction as the record, then delivered in
the background. If GRC is down it is retried with growing delays, so nothing is
lost. GRC can receive the same message twice and must ignore repeats by ID.
"""
import asyncio
import os
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database import db


def queue(session: Session, kind: str, data: dict) -> None:
    session.add(db.Outbox(kind=kind, payload=data, delivered_at=None,
                          next_try_at=db.sortable(datetime.now(timezone.utc))))


def deliver_due(base_url: str, post=httpx.post, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    headers = {"X-API-Key": os.getenv("GRC_WEBHOOK_KEY", "")}
    sent = 0
    with Session(db.engine) as session:
        due = session.scalars(
            select(db.Outbox)
            .where(db.Outbox.delivered_at.is_(None), db.Outbox.next_try_at <= db.sortable(now))
            .order_by(db.Outbox.id).limit(50)).all()
        for message in due:
            try:
                post(f"{base_url}/webhooks/{message.kind}", json=message.payload,
                     headers=headers, timeout=3).raise_for_status()
                message.delivered_at = db.sortable(now)
                sent += 1
            except httpx.HTTPError:
                message.attempts += 1
                delay = min(5 * 2 ** min(message.attempts, 10), 300)
                message.next_try_at = db.sortable(now + timedelta(seconds=delay))
            session.commit()
    return sent


async def worker(base_url: str) -> None:
    while True:
        try:
            await asyncio.to_thread(deliver_due, base_url.rstrip("/"))
        except Exception as problem:  # keep the loop alive and show why
            print(f"notification worker: {problem}")
        await asyncio.sleep(5)
