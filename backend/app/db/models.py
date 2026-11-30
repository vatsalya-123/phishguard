
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    # Nullable to preserve imported historical investigations.
    owner_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    email_fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    model_score: Mapped[float] = mapped_column(Float, nullable=False)
    model_recommendation: Mapped[str] = mapped_column(String(20), nullable=False)

    url_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ip_url_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    shortener_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str] = mapped_column(String(30), default="application", nullable=False)

    events: Mapped[list["DecisionEvent"]] = relationship(
        back_populates="investigation",
        order_by="DecisionEvent.id",
    )


class DecisionEvent(Base):
    __tablename__ = "decision_events"

    __table_args__ = (
        CheckConstraint(
            "event_type IN ('Model analysis', 'Human override')",
            name="ck_decision_event_type",
        ),
        CheckConstraint(
            "final_decision IN ('Deliver', 'Review', 'Quarantine')",
            name="ck_final_decision",
        ),
        UniqueConstraint(
            "legacy_source",
            "legacy_row_number",
            name="uq_legacy_event_source_row",
        ),
        Index("ix_decision_events_fingerprint", "email_fingerprint"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id"),
        nullable=True,
        index=True,
    )

    # Nullable for historical events imported before user accounts existed.
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    email_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    model_score: Mapped[float] = mapped_column(Float, nullable=False)
    model_recommendation: Mapped[str] = mapped_column(String(20), nullable=False)
    final_decision: Mapped[str] = mapped_column(String(20), nullable=False)

    event_type: Mapped[str] = mapped_column(String(30), nullable=False)
    override_reason: Mapped[str | None] = mapped_column(String(2000), nullable=True)

    url_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ip_url_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    shortener_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)

    legacy_source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    legacy_row_number: Mapped[int | None] = mapped_column(Integer, nullable=True)

    investigation: Mapped[Investigation | None] = relationship(
        back_populates="events"
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(
        String(320), nullable=False, unique=True, index=True
    )
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
