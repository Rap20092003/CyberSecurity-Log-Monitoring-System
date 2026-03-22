"""
ETL Load Layer — Bulk insert and upsert to PostgreSQL warehouse.
"""

import json
import logging
from datetime import datetime

from sqlalchemy import create_engine, text, inspect
from sqlalchemy.orm import sessionmaker

from etl.config import config

logger = logging.getLogger(__name__)


class WarehouseLoader:
    """Manages loading transformed records into the data warehouse."""

    def __init__(self, connection_string: str | None = None):
        self.engine = create_engine(
            connection_string or config.db.connection_string,
            pool_size=5,
            max_overflow=10,
            pool_pre_ping=True,
            echo=False,
        )
        self.Session = sessionmaker(bind=self.engine)

    def health_check(self) -> bool:
        """Verify database connectivity."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            logger.info("Database connection OK")
            return True
        except Exception as e:
            logger.error("Database health check failed: %s", e)
            return False

    def bulk_insert_events(self, records: list[dict], batch_id: str | None = None) -> int:
        """Insert transformed records into fact_security_events."""
        if not records:
            return 0

        batch_id = batch_id or f"ETL-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        inserted = 0

        insert_sql = text("""
            INSERT INTO fact_security_events (
                event_timestamp, event_type, event_action, event_outcome,
                bytes_in, bytes_out, packet_count, duration_ms,
                risk_score, raw_log, parsed_payload,
                etl_batch_id, data_source_file, ingestion_timestamp
            ) VALUES (
                :event_timestamp, :event_type, :event_action, :event_outcome,
                :bytes_in, :bytes_out, :packet_count, :duration_ms,
                :risk_score, :raw_log, :parsed_payload::jsonb,
                :etl_batch_id, :data_source_file, NOW()
            )
        """)

        with self.Session() as session:
            try:
                for i in range(0, len(records), config.batch_size):
                    batch = records[i:i + config.batch_size]
                    params = []
                    for rec in batch:
                        params.append({
                            "event_timestamp": rec.get("event_timestamp", datetime.now()),
                            "event_type": rec.get("event_type", "log"),
                            "event_action": rec.get("event_action", "detected"),
                            "event_outcome": rec.get("event_outcome", "unknown"),
                            "bytes_in": rec.get("bytes_in", 0),
                            "bytes_out": rec.get("bytes_out", 0),
                            "packet_count": rec.get("packet_count", 0),
                            "duration_ms": rec.get("duration_ms", 0),
                            "risk_score": rec.get("risk_score", 0),
                            "raw_log": rec.get("raw_log", ""),
                            "parsed_payload": rec.get("parsed_payload", "{}"),
                            "etl_batch_id": batch_id,
                            "data_source_file": rec.get("source_file", ""),
                        })

                    session.execute(insert_sql, params)
                    inserted += len(batch)
                    logger.info("Inserted batch %d-%d (%d records)",
                                i, i + len(batch), len(batch))

                session.commit()
                logger.info("Committed %d records (batch: %s)", inserted, batch_id)
            except Exception as e:
                session.rollback()
                logger.error("Bulk insert failed: %s", e)
                raise

        return inserted

    def upsert_dimension(self, table: str, records: list[dict],
                         conflict_columns: list[str]) -> int:
        """Upsert dimension records using INSERT ... ON CONFLICT."""
        if not records:
            return 0

        # Get table columns
        inspector = inspect(self.engine)
        columns = [col["name"] for col in inspector.get_columns(table)]

        # Filter record keys to valid columns
        valid_keys = [k for k in records[0].keys() if k in columns]
        non_conflict_keys = [k for k in valid_keys if k not in conflict_columns]

        # Build dynamic SQL
        col_list = ", ".join(valid_keys)
        val_list = ", ".join(f":{k}" for k in valid_keys)
        update_list = ", ".join(f"{k} = EXCLUDED.{k}" for k in non_conflict_keys)
        conflict_list = ", ".join(conflict_columns)

        sql = text(f"""
            INSERT INTO {table} ({col_list})
            VALUES ({val_list})
            ON CONFLICT ({conflict_list}) DO UPDATE SET {update_list}
        """)

        upserted = 0
        with self.Session() as session:
            try:
                for rec in records:
                    filtered = {k: rec[k] for k in valid_keys if k in rec}
                    session.execute(sql, filtered)
                    upserted += 1
                session.commit()
                logger.info("Upserted %d records into %s", upserted, table)
            except Exception as e:
                session.rollback()
                logger.error("Upsert failed for %s: %s", table, e)
                raise

        return upserted

    def get_table_counts(self) -> dict[str, int]:
        """Get row counts for all warehouse tables."""
        tables = [
            "fact_security_events", "dim_source", "dim_threat",
            "dim_severity", "dim_user", "dim_destination", "dim_time",
        ]
        counts = {}
        with self.engine.connect() as conn:
            for table in tables:
                try:
                    result = conn.execute(text(f"SELECT COUNT(*) FROM {table}"))
                    counts[table] = result.scalar()
                except Exception:
                    counts[table] = -1
        return counts

    def refresh_materialized_views(self):
        """Refresh all materialized views after data load."""
        views = [
            "mv_hourly_event_summary",
            "mv_daily_threat_summary",
            "mv_attack_surface",
            "mv_mitre_heatmap",
            "mv_sla_compliance",
        ]
        with self.engine.connect() as conn:
            for view in views:
                try:
                    conn.execute(text(f"REFRESH MATERIALIZED VIEW {view}"))
                    logger.info("Refreshed: %s", view)
                except Exception as e:
                    logger.warning("Could not refresh %s: %s", view, e)
            conn.commit()
