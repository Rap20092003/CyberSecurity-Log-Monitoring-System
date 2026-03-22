"""
Airflow DAG — Security Log ETL Pipeline

Scheduled DAG that:
  1. Extracts logs from configured sources
  2. Transforms and enriches events
  3. Loads into the data warehouse
  4. Refreshes materialized views
  5. Sends alerts for critical findings
"""

from datetime import datetime, timedelta

from airflow import DAG
from airflow.operators.python import PythonOperator
from airflow.operators.bash import BashOperator
from airflow.utils.dates import days_ago

# ── DAG Default Args ─────────────────────────────────────────────
default_args = {
    "owner": "secops",
    "depends_on_past": False,
    "email": ["soc-alerts@secops.local"],
    "email_on_failure": True,
    "email_on_retry": False,
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
    "execution_timeout": timedelta(hours=1),
}

# ── DAG Definition ───────────────────────────────────────────────
dag = DAG(
    dag_id="security_log_etl",
    default_args=default_args,
    description="Cybersecurity log ingestion, transformation, and loading",
    schedule_interval="*/15 * * * *",   # Every 15 minutes
    start_date=days_ago(1),
    catchup=False,
    max_active_runs=1,
    tags=["security", "etl", "logs"],
)


# ── Task Functions ───────────────────────────────────────────────

def run_health_check(**context):
    """Verify database and pipeline connectivity."""
    from etl.load import WarehouseLoader
    loader = WarehouseLoader()
    if not loader.health_check():
        raise Exception("Database health check failed")
    counts = loader.get_table_counts()
    context["ti"].xcom_push(key="table_counts", value=counts)
    return counts


def run_etl_pipeline(**context):
    """Execute the full ETL pipeline."""
    from etl.pipeline import ETLPipeline
    pipeline = ETLPipeline()
    stats = pipeline.run(source_path="/opt/airflow/data/incoming/")
    context["ti"].xcom_push(key="etl_stats", value=stats)
    if stats["errors"] > 0:
        raise Exception(f"ETL completed with {stats['errors']} errors")
    return stats


def check_critical_events(**context):
    """Query for new critical events and trigger alerts."""
    from sqlalchemy import create_engine, text
    from etl.config import config

    engine = create_engine(config.db.connection_string)
    with engine.connect() as conn:
        result = conn.execute(text("""
            SELECT COUNT(*) as critical_count
            FROM fact_security_events f
            JOIN dim_severity s ON f.severity_id = s.severity_id
            WHERE s.severity_code = 5
              AND f.ingestion_timestamp >= NOW() - INTERVAL '20 minutes'
        """))
        row = result.fetchone()
        critical_count = row[0] if row else 0

    if critical_count > 0:
        context["ti"].xcom_push(key="critical_alert", value=True)
        context["ti"].xcom_push(key="critical_count", value=critical_count)
        # In production: send to PagerDuty, Slack, etc.
        print(f"⚠️ ALERT: {critical_count} new critical events detected!")

    return critical_count


def refresh_views(**context):
    """Refresh materialized views for dashboard."""
    from etl.load import WarehouseLoader
    loader = WarehouseLoader()
    loader.refresh_materialized_views()


# ── Task Definitions ─────────────────────────────────────────────

health_check = PythonOperator(
    task_id="health_check",
    python_callable=run_health_check,
    dag=dag,
)

extract_transform_load = PythonOperator(
    task_id="extract_transform_load",
    python_callable=run_etl_pipeline,
    dag=dag,
)

alert_check = PythonOperator(
    task_id="check_critical_events",
    python_callable=check_critical_events,
    dag=dag,
)

refresh_mat_views = PythonOperator(
    task_id="refresh_materialized_views",
    python_callable=refresh_views,
    dag=dag,
)

cleanup = BashOperator(
    task_id="archive_processed_files",
    bash_command=(
        'mv /opt/airflow/data/incoming/*.* '
        '/opt/airflow/data/processed/$(date +%Y%m%d)/ 2>/dev/null || true'
    ),
    dag=dag,
)

# ── Task Dependencies ────────────────────────────────────────────
health_check >> extract_transform_load >> [alert_check, refresh_mat_views] >> cleanup
