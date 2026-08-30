"""Add authentication, append-only audit, scan metadata, operations and reports.

This is strictly additive and preserves tenants, token caches, scans, findings and changes.
"""
from alembic import op
import sqlalchemy as sa
revision = "20260830_01"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("users",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("email",sa.String(320),nullable=False),
      sa.Column("display_name",sa.String(255),nullable=False), sa.Column("password_hash",sa.Text(),nullable=False),
      sa.Column("role",sa.String(20),nullable=False), sa.Column("enabled",sa.Boolean(),nullable=False,server_default=sa.true()),
      sa.Column("failed_login_count",sa.Integer(),nullable=False,server_default="0"), sa.Column("locked_until",sa.DateTime(timezone=True)),
      sa.Column("last_login_at",sa.DateTime(timezone=True)), sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
      sa.Column("updated_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
      sa.CheckConstraint("role IN ('ADMIN','TECHNICIAN','READ_ONLY')",name="ck_users_role"), sa.UniqueConstraint("email"))
    op.create_index("ix_users_email","users",["email"],unique=True); op.create_index("ix_users_role","users",["role"])
    op.create_table("app_sessions",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=False),
      sa.Column("token_hash",sa.String(64),nullable=False,unique=True), sa.Column("csrf_secret",sa.String(64),nullable=False),
      sa.Column("ip_address",sa.String(64)), sa.Column("user_agent",sa.String(500)),
      sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
      sa.Column("last_seen_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
      sa.Column("expires_at",sa.DateTime(timezone=True),nullable=False), sa.Column("revoked_at",sa.DateTime(timezone=True)))
    op.create_index("ix_app_sessions_user_id","app_sessions",["user_id"]); op.create_index("ix_app_sessions_token_hash","app_sessions",["token_hash"],unique=True); op.create_index("ix_app_sessions_expires_at","app_sessions",["expires_at"])
    op.create_table("login_attempts",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("email",sa.String(320),nullable=False),
      sa.Column("user_id",sa.Integer(),sa.ForeignKey("users.id")), sa.Column("succeeded",sa.Boolean(),nullable=False),
      sa.Column("reason",sa.String(100),nullable=False), sa.Column("ip_address",sa.String(64)), sa.Column("user_agent",sa.String(500)),
      sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
    op.create_index("ix_login_attempts_email","login_attempts",["email"]); op.create_index("ix_login_attempts_created_at","login_attempts",["created_at"])
    op.create_table("operations",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("correlation_id",sa.String(36),nullable=False,unique=True),
      sa.Column("tenant_id_fk",sa.Integer(),sa.ForeignKey("tenants.id")), sa.Column("actor_user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=False),
      sa.Column("operation_type",sa.String(50),nullable=False), sa.Column("status",sa.String(20),nullable=False,server_default="PENDING"),
      sa.Column("target_type",sa.String(100)), sa.Column("target_id",sa.String(255)), sa.Column("requested_state",sa.JSON(),nullable=False,server_default="{}"),
      sa.Column("before_scan_id",sa.Integer(),sa.ForeignKey("scans.id")), sa.Column("after_scan_id",sa.Integer(),sa.ForeignKey("scans.id")),
      sa.Column("started_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()), sa.Column("completed_at",sa.DateTime(timezone=True)))
    for col in ("correlation_id","tenant_id_fk","actor_user_id","operation_type","status"): op.create_index(f"ix_operations_{col}","operations",[col],unique=col=="correlation_id")
    op.add_column("changes",sa.Column("operation_id",sa.Integer(),sa.ForeignKey("operations.id"),nullable=True))
    op.create_index("ix_changes_operation_id","changes",["operation_id"])
    op.create_table("scan_metadata",
      sa.Column("scan_id",sa.Integer(),sa.ForeignKey("scans.id"),primary_key=True), sa.Column("scan_type",sa.String(30),nullable=False),
      sa.Column("status",sa.String(20),nullable=False), sa.Column("initiated_by_user_id",sa.Integer(),sa.ForeignKey("users.id")),
      sa.Column("operation_id",sa.Integer(),sa.ForeignKey("operations.id")), sa.Column("schema_version",sa.Integer(),nullable=False,server_default="1"),
      sa.Column("snapshot_hash",sa.String(64),nullable=False), sa.Column("completed_at",sa.DateTime(timezone=True)))
    op.create_index("ix_scan_metadata_scan_type","scan_metadata",["scan_type"]); op.create_index("ix_scan_metadata_status","scan_metadata",["status"])
    op.create_table("audit_events",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("correlation_id",sa.String(36),nullable=False),
      sa.Column("operation_id",sa.Integer(),sa.ForeignKey("operations.id")), sa.Column("actor_user_id",sa.Integer(),sa.ForeignKey("users.id")),
      sa.Column("tenant_id_fk",sa.Integer(),sa.ForeignKey("tenants.id")), sa.Column("action",sa.String(100),nullable=False),
      sa.Column("target_type",sa.String(100)), sa.Column("target_id",sa.String(255)),
      sa.Column("before_state",sa.JSON(),nullable=False,server_default="{}"), sa.Column("requested_state",sa.JSON(),nullable=False,server_default="{}"),
      sa.Column("resulting_state",sa.JSON(),nullable=False,server_default="{}"), sa.Column("status",sa.String(20),nullable=False),
      sa.Column("graph_response",sa.JSON(),nullable=False,server_default="{}"), sa.Column("verification_result",sa.JSON(),nullable=False,server_default="{}"),
      sa.Column("error_message",sa.Text()), sa.Column("ip_address",sa.String(64)), sa.Column("user_agent",sa.String(500)),
      sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
    for col in ("correlation_id","operation_id","actor_user_id","tenant_id_fk","action","status","created_at"): op.create_index(f"ix_audit_events_{col}","audit_events",[col])
    op.create_table("report_artifacts",
      sa.Column("id",sa.Integer(),primary_key=True), sa.Column("tenant_id_fk",sa.Integer(),sa.ForeignKey("tenants.id"),nullable=False),
      sa.Column("report_type",sa.String(30),nullable=False), sa.Column("source_scan_id",sa.Integer(),sa.ForeignKey("scans.id"),nullable=False),
      sa.Column("before_scan_id",sa.Integer(),sa.ForeignKey("scans.id")), sa.Column("after_scan_id",sa.Integer(),sa.ForeignKey("scans.id")),
      sa.Column("operation_id",sa.Integer(),sa.ForeignKey("operations.id")), sa.Column("generated_by_user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=False),
      sa.Column("renderer_version",sa.String(30),nullable=False), sa.Column("source_snapshot",sa.JSON(),nullable=False),
      sa.Column("storage_path",sa.String(500),nullable=False), sa.Column("content_sha256",sa.String(64),nullable=False),
      sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
    for col in ("tenant_id_fk","report_type","source_scan_id","created_at"): op.create_index(f"ix_report_artifacts_{col}","report_artifacts",[col])
    op.execute("""CREATE FUNCTION msa_prevent_snapshot_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP = 'UPDATE' AND OLD.xmin::text::bigint = txid_current() THEN RETURN NEW; END IF; RAISE EXCEPTION 'historical snapshots are immutable'; END $$""")
    op.execute("CREATE TRIGGER scans_immutable BEFORE UPDATE OR DELETE ON scans FOR EACH ROW EXECUTE FUNCTION msa_prevent_snapshot_mutation()")
    op.execute("CREATE TRIGGER findings_immutable BEFORE UPDATE OR DELETE ON findings FOR EACH ROW EXECUTE FUNCTION msa_prevent_snapshot_mutation()")
    op.execute("CREATE TRIGGER report_artifacts_immutable BEFORE UPDATE OR DELETE ON report_artifacts FOR EACH ROW EXECUTE FUNCTION msa_prevent_snapshot_mutation()")
    op.execute("""CREATE FUNCTION msa_prevent_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit_events are append-only'; END $$""")
    op.execute("CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION msa_prevent_audit_mutation()")
    op.execute("""INSERT INTO scan_metadata(scan_id,scan_type,status,schema_version,snapshot_hash,completed_at)
      SELECT id,'LEGACY','SUCCESS',1,md5(payload::text || id::text) || md5(id::text || payload::text),created_at FROM scans ON CONFLICT DO NOTHING""")

def downgrade():
    raise RuntimeError("Security foundation downgrade is intentionally disabled to protect audit/history data")
