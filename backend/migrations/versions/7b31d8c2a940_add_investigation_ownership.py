from alembic import op
import sqlalchemy as sa


revision = "7b31d8c2a940"
down_revision = "aeae98afd0ec"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("investigations") as batch_op:
        batch_op.add_column(
            sa.Column("owner_user_id", sa.Integer(), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_investigations_owner_user_id_users",
            "users",
            ["owner_user_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index(
            "ix_investigations_owner_user_id",
            ["owner_user_id"],
        )

    with op.batch_alter_table("decision_events") as batch_op:
        batch_op.add_column(
            sa.Column("actor_user_id", sa.Integer(), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_decision_events_actor_user_id_users",
            "users",
            ["actor_user_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index(
            "ix_decision_events_actor_user_id",
            ["actor_user_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("decision_events") as batch_op:
        batch_op.drop_index("ix_decision_events_actor_user_id")
        batch_op.drop_constraint(
            "fk_decision_events_actor_user_id_users",
            type_="foreignkey",
        )
        batch_op.drop_column("actor_user_id")

    with op.batch_alter_table("investigations") as batch_op:
        batch_op.drop_index("ix_investigations_owner_user_id")
        batch_op.drop_constraint(
            "fk_investigations_owner_user_id_users",
            type_="foreignkey",
        )
        batch_op.drop_column("owner_user_id")
