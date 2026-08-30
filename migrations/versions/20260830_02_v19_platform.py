"""V19 admin, SMTP settings and forced password change.

Additive only. Existing tenant, scan, finding, change, token-cache, operation,
audit and report rows are not modified or deleted.
"""
from alembic import op
import sqlalchemy as sa

revision = "20260830_02"
down_revision = "20260830_01"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )

    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", sa.Text(), nullable=False, server_default=""),
        sa.Column("encrypted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_by_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    # V19 intentionally forces all existing application users to change their
    # current password once. This ensures the bootstrap/admin password is never
    # silently retained.
    op.execute("UPDATE users SET must_change_password = TRUE")


def downgrade():
    raise RuntimeError("V19 downgrade is intentionally disabled to protect security/audit state")
