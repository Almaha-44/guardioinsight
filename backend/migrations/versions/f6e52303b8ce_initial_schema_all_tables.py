"""initial schema - all tables

Revision ID: f6e52303b8ce
Revises: 
Create Date: 2026-02-18 02:48:50.962236

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f6e52303b8ce'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    # Users table
    op.create_table('users',
        sa.Column('user_id', sa.Integer(), primary_key=True),
        sa.Column('username', sa.String(50), nullable=False, unique=True),
        sa.Column('email', sa.String(100), nullable=False, unique=True),
        sa.Column('password_hash', sa.String(255), nullable=False),
        sa.Column('role', sa.String(20), server_default='user'),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('last_login', sa.DateTime()),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('1')),
    )
    op.create_index('ix_users_username', 'users', ['username'], unique=True)
    op.create_index('ix_users_email', 'users', ['email'], unique=True)

    # URL Analysis table
    op.create_table('url_analysis',
        sa.Column('analysis_id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.user_id'), nullable=True),
        sa.Column('url', sa.Text(), nullable=False),
        sa.Column('prediction', sa.String(20), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('severity', sa.String(10)),
        sa.Column('explanation', sa.Text()),
        sa.Column('features', sa.JSON()),
        sa.Column('source', sa.String(20)),
        sa.Column('created_at', sa.DateTime()),
    )
    op.create_index('ix_url_analysis_created_at', 'url_analysis', ['created_at'])

    # Text Analysis table
    op.create_table('text_analysis',
        sa.Column('analysis_id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.user_id'), nullable=True),
        sa.Column('text_content', sa.Text(), nullable=False),
        sa.Column('text_type', sa.String(20)),
        sa.Column('prediction', sa.String(20), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('severity', sa.String(10)),
        sa.Column('explanation', sa.Text()),
        sa.Column('language', sa.String(10)),
        sa.Column('created_at', sa.DateTime()),
    )
    op.create_index('ix_text_analysis_created_at', 'text_analysis', ['created_at'])

    # Network Alerts table
    op.create_table('network_alerts',
        sa.Column('alert_id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.user_id'), nullable=True),
        sa.Column('alert_type', sa.String(50), nullable=False),
        sa.Column('severity', sa.String(10), nullable=False),
        sa.Column('description', sa.Text()),
        sa.Column('network_data', sa.JSON()),
        sa.Column('resolved', sa.Boolean(), server_default=sa.text('0')),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('resolved_at', sa.DateTime()),
    )
    op.create_index('ix_network_alerts_created_at', 'network_alerts', ['created_at'])

    # User Reports table
    op.create_table('user_reports',
        sa.Column('report_id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.user_id'), nullable=True),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('content_type', sa.String(20)),
        sa.Column('reported_label', sa.String(20), nullable=False),
        sa.Column('original_prediction', sa.String(20)),
        sa.Column('status', sa.String(20), server_default='pending'),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('processed_at', sa.DateTime()),
        sa.Column('processed_by', sa.Integer(), sa.ForeignKey('users.user_id'), nullable=True),
    )
    op.create_index('ix_user_reports_created_at', 'user_reports', ['created_at'])
    op.create_index('ix_user_reports_status', 'user_reports', ['status'])

    # Blacklist table
    op.create_table('blacklist',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('content', sa.Text(), nullable=False, unique=True),
        sa.Column('content_type', sa.String(20)),
        sa.Column('reason', sa.Text()),
        sa.Column('added_by', sa.Integer(), sa.ForeignKey('users.user_id')),
        sa.Column('created_at', sa.DateTime()),
    )
    op.create_index('ix_blacklist_content', 'blacklist', ['content'])

    # System Logs table
    op.create_table('system_logs',
        sa.Column('log_id', sa.Integer(), primary_key=True),
        sa.Column('log_level', sa.String(20)),
        sa.Column('module', sa.String(50)),
        sa.Column('message', sa.Text()),
        sa.Column('log_metadata', sa.JSON()),
        sa.Column('created_at', sa.DateTime()),
    )
    op.create_index('ix_system_logs_created_at', 'system_logs', ['created_at'])


def downgrade():
    op.drop_table('system_logs')
    op.drop_table('blacklist')
    op.drop_table('user_reports')
    op.drop_table('network_alerts')
    op.drop_table('text_analysis')
    op.drop_table('url_analysis')
    op.drop_table('users')
