from __future__ import annotations

import csv
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sqlalchemy import func, select

from backend.app.db import DecisionEvent, Investigation
from backend.app.db.base import Base
from backend.app.db.session import engine, SessionLocal


SOURCE = ROOT / "reports" / "dashboard_audit.csv"
SOURCE_KEY = "reports/dashboard_audit.csv"

REQUIRED_COLUMNS = {
    "timestamp",
    "email_fingerprint",
    "model_risk_score",
    "model_recommendation",
    "final_decision",
    "event",
    "override_reason",
    "url_count",
    "ip_url_count",
    "shortener_count",
}

ALLOWED_DECISIONS = {"Deliver", "Review", "Quarantine"}
ALLOWED_EVENTS = {"Model analysis", "Human override"}


def load_and_validate_rows():
    if not SOURCE.is_file():
        raise FileNotFoundError(f"Legacy audit CSV not found: {SOURCE}")

    with SOURCE.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        headers = set(reader.fieldnames or [])
        missing = REQUIRED_COLUMNS - headers
        if missing:
            raise ValueError(f"CSV is missing required columns: {sorted(missing)}")

        rows = list(reader)

    if len(rows) != 13:
        raise ValueError(
            f"Expected 13 legacy audit records, but found {len(rows)}. "
            "Stop and inspect the CSV before importing."
        )

    validated = []
    event_counts = {"Model analysis": 0, "Human override": 0}

    for row_number, row in enumerate(rows, start=1):
        fingerprint = (row.get("email_fingerprint") or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", fingerprint):
            raise ValueError(f"Invalid SHA-256 fingerprint on CSV row {row_number}")

        try:
            score = float(row["model_risk_score"])
        except (TypeError, ValueError):
            raise ValueError(f"Invalid model score on CSV row {row_number}")

        if not 0.0 <= score <= 1.0:
            raise ValueError(f"Model score out of range on CSV row {row_number}")

        recommendation = (row.get("model_recommendation") or "").strip()
        final_decision = (row.get("final_decision") or "").strip()
        event_type = (row.get("event") or "").strip()

        if recommendation not in ALLOWED_DECISIONS:
            raise ValueError(f"Invalid recommendation on CSV row {row_number}")
        if final_decision not in ALLOWED_DECISIONS:
            raise ValueError(f"Invalid final decision on CSV row {row_number}")
        if event_type not in ALLOWED_EVENTS:
            raise ValueError(f"Invalid event type on CSV row {row_number}")

        timestamp = (row.get("timestamp") or "").strip()
        try:
            datetime.fromisoformat(timestamp)
        except ValueError:
            raise ValueError(f"Invalid ISO-8601 timestamp on CSV row {row_number}")

        counts = {}
        for field in ("url_count", "ip_url_count", "shortener_count"):
            try:
                value = int(row[field])
            except (TypeError, ValueError):
                raise ValueError(f"Invalid {field} on CSV row {row_number}")
            if value < 0:
                raise ValueError(f"Negative {field} on CSV row {row_number}")
            counts[field] = value

        reason = (row.get("override_reason") or "").strip() or None
        if event_type == "Human override" and not reason:
            raise ValueError(f"Human override has no reason on CSV row {row_number}")

        if event_type == "Model analysis" and final_decision != recommendation:
            raise ValueError(
                f"Model analysis decision mismatch on CSV row {row_number}"
            )

        event_counts[event_type] += 1
        validated.append({
            "row_number": row_number,
            "fingerprint": fingerprint,
            "score": score,
            "recommendation": recommendation,
            "final_decision": final_decision,
            "event_type": event_type,
            "reason": reason,
            "timestamp": timestamp,
            **counts,
        })

    if event_counts != {"Model analysis": 8, "Human override": 5}:
        raise ValueError(f"Unexpected event distribution: {event_counts}")

    return validated


def main():
    rows = load_and_validate_rows()

    # Create the local tables if they do not exist yet.
    Base.metadata.create_all(bind=engine)

    with SessionLocal() as db:
        existing_count = db.scalar(
            select(func.count())
            .select_from(DecisionEvent)
            .where(DecisionEvent.legacy_source == SOURCE_KEY)
        )

        if existing_count == len(rows):
            investigation_count = db.scalar(
                select(func.count())
                .select_from(Investigation)
                .where(Investigation.source == "legacy_csv")
            )
            print("Legacy audit data has already been imported.")
            print(f"Existing decision events for this source: {existing_count}")
            print(f"Legacy investigations in database: {investigation_count}")
            return

        if existing_count:
            raise RuntimeError(
                f"Found a partial import ({existing_count}/{len(rows)} events). "
                "No changes were made. Inspect the database before proceeding."
            )

        latest_investigation_by_fingerprint = {}

        try:
            for item in rows:
                investigation_id = latest_investigation_by_fingerprint.get(
                    item["fingerprint"]
                )

                if item["event_type"] == "Model analysis":
                    investigation = Investigation(
                        email_fingerprint=item["fingerprint"],
                        model_score=item["score"],
                        model_recommendation=item["recommendation"],
                        url_count=item["url_count"],
                        ip_url_count=item["ip_url_count"],
                        shortener_count=item["shortener_count"],
                        created_at=item["timestamp"],
                        source="legacy_csv",
                    )
                    db.add(investigation)
                    db.flush()

                    investigation_id = investigation.id
                    latest_investigation_by_fingerprint[
                        item["fingerprint"]
                    ] = investigation_id

                elif investigation_id is None:
                    raise ValueError(
                        "A human override appears before any matching model "
                        f"analysis (CSV row {item['row_number']})."
                    )

                event = DecisionEvent(
                    investigation_id=investigation_id,
                    email_fingerprint=item["fingerprint"],
                    model_score=item["score"],
                    model_recommendation=item["recommendation"],
                    final_decision=item["final_decision"],
                    event_type=item["event_type"],
                    override_reason=item["reason"],
                    url_count=item["url_count"],
                    ip_url_count=item["ip_url_count"],
                    shortener_count=item["shortener_count"],
                    occurred_at=item["timestamp"],
                    legacy_source=SOURCE_KEY,
                    legacy_row_number=item["row_number"],
                )
                db.add(event)

            db.commit()

        except Exception:
            db.rollback()
            raise

        investigation_count = db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.source == "legacy_csv")
        )
        event_count = db.scalar(
            select(func.count())
            .select_from(DecisionEvent)
            .where(DecisionEvent.legacy_source == SOURCE_KEY)
        )
        analysis_count = db.scalar(
            select(func.count())
            .select_from(DecisionEvent)
            .where(
                DecisionEvent.legacy_source == SOURCE_KEY,
                DecisionEvent.event_type == "Model analysis",
            )
        )
        override_count = db.scalar(
            select(func.count())
            .select_from(DecisionEvent)
            .where(
                DecisionEvent.legacy_source == SOURCE_KEY,
                DecisionEvent.event_type == "Human override",
            )
        )
        linked_override_count = db.scalar(
            select(func.count())
            .select_from(DecisionEvent)
            .where(
                DecisionEvent.legacy_source == SOURCE_KEY,
                DecisionEvent.event_type == "Human override",
                DecisionEvent.investigation_id.is_not(None),
            )
        )

        assert investigation_count == 8, investigation_count
        assert event_count == 13, event_count
        assert analysis_count == 8, analysis_count
        assert override_count == 5, override_count
        assert linked_override_count == 5, linked_override_count

        print("\nLEGACY AUDIT IMPORT PASSED")
        print(f"Investigations imported: {investigation_count}")
        print(f"Decision events imported: {event_count}")
        print(f"Model analysis events: {analysis_count}")
        print(f"Human override events: {override_count}")
        print(f"Overrides linked to investigations: {linked_override_count}")
        print("Original CSV was not modified.")


if __name__ == "__main__":
    main()
