from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, DateTime, Text, ForeignKey, Boolean, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.db import Base

def now(): return datetime.now(timezone.utc)

class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(255), default="Microsoft 365 Tenant")
    primary_domain: Mapped[str] = mapped_column(String(255), default="")
    customer_email: Mapped[str] = mapped_column(String(255), default="")
    token_cache_enc: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    scans = relationship("Scan", back_populates="tenant", cascade="all,delete")

class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id_fk: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    secure_score: Mapped[float] = mapped_column(Float, default=0)
    max_score: Mapped[float] = mapped_column(Float, default=0)
    percent: Mapped[float] = mapped_column(Float, default=0)
    active_users: Mapped[int] = mapped_column(Integer, default=0)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    tenant = relationship("Tenant", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all,delete")

class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    control_id: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(500))
    category: Mapped[str] = mapped_column(String(100), default="General")
    current_score: Mapped[float] = mapped_column(Float, default=0)
    max_score: Mapped[float] = mapped_column(Float, default=0)
    possible_gain: Mapped[float] = mapped_column(Float, default=0)
    priority: Mapped[str] = mapped_column(String(30), default="RECOMMENDED")
    cost_band: Mapped[str] = mapped_column(String(30), default="$0")
    effort: Mapped[str] = mapped_column(String(30), default="LOW")
    user_impact: Mapped[str] = mapped_column(String(30), default="LOW")
    risk: Mapped[str] = mapped_column(String(30), default="MEDIUM")
    automatable: Mapped[bool] = mapped_column(Boolean, default=False)
    remediation_key: Mapped[str] = mapped_column(String(255), default="")
    rationale: Mapped[str] = mapped_column(Text, default="")
    implementation: Mapped[str] = mapped_column(Text, default="")
    license_note: Mapped[str] = mapped_column(String(255), default="")
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    scan = relationship("Scan", back_populates="findings")

class Change(Base):
    __tablename__ = "changes"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id_fk: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    action_key: Mapped[str] = mapped_column(String(255))
    requested_by: Mapped[str] = mapped_column(String(255), default="technician")
    status: Mapped[str] = mapped_column(String(40), default="PENDING")
    before_state: Mapped[dict] = mapped_column(JSON, default=dict)
    after_state: Mapped[dict] = mapped_column(JSON, default=dict)
    rollback_state: Mapped[dict] = mapped_column(JSON, default=dict)
    result_message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    operation_id: Mapped[int | None] = mapped_column(ForeignKey("operations.id"), nullable=True, index=True)
