"""
Spark Batch Processing — Historical threat analysis and aggregation.

Usage:
    spark-submit --master local[*] spark/batch_processing.py
"""

import os
import sys
from pyspark.sql import functions as F
from pyspark.sql.window import Window

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from spark.spark_config import get_spark_session


def main():
    spark = get_spark_session("SecurityBatchAnalysis")

    # ── Load data from PostgreSQL warehouse ──────────────────
    jdbc_url = f"jdbc:postgresql://{os.getenv('POSTGRES_HOST', 'localhost')}:5432/security_logs"
    jdbc_props = {
        "user": os.getenv("POSTGRES_USER", "secops"),
        "password": os.getenv("POSTGRES_PASSWORD", "changeme_secops_2026"),
        "driver": "org.postgresql.Driver",
    }

    # Read fact and dimension tables
    events_df = spark.read.jdbc(jdbc_url, "fact_security_events", properties=jdbc_props)
    threats_df = spark.read.jdbc(jdbc_url, "dim_threat", properties=jdbc_props)
    sources_df = spark.read.jdbc(jdbc_url, "dim_source", properties=jdbc_props)
    severity_df = spark.read.jdbc(jdbc_url, "dim_severity", properties=jdbc_props)
    users_df = spark.read.jdbc(jdbc_url, "dim_user", properties=jdbc_props)

    # Cache frequently used DataFrames
    events_df.cache()
    threats_df.cache()

    print("=" * 60)
    print("BATCH ANALYSIS: Cybersecurity Log Processing")
    print(f"Total events: {events_df.count()}")
    print("=" * 60)

    # ── 1. Threat Aggregation by Category ────────────────────
    print("\n📊 1. Threat Aggregation by Category")
    threat_agg = (
        events_df
        .join(threats_df, "threat_id")
        .groupBy("threat_category")
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk_score"),
            F.max("risk_score").alias("max_risk_score"),
            F.countDistinct("source_id").alias("unique_sources"),
            F.sum("bytes_in").alias("total_bytes_in"),
        )
        .orderBy(F.desc("event_count"))
    )
    threat_agg.show(truncate=False)

    # ── 2. MITRE ATT&CK Tactic Distribution ─────────────────
    print("\n🎯 2. MITRE ATT&CK Tactic Distribution")
    mitre_dist = (
        events_df
        .join(threats_df, "threat_id")
        .filter(F.col("mitre_tactic_name").isNotNull())
        .groupBy("mitre_tactic_name", "mitre_tactic_id")
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk"),
            F.countDistinct("mitre_technique_id").alias("technique_count"),
        )
        .orderBy(F.desc("event_count"))
    )
    mitre_dist.show(truncate=False)

    # ── 3. Top Attackers Analysis ────────────────────────────
    print("\n🏴‍☠️ 3. Top Attacking Sources")
    top_attackers = (
        events_df
        .join(sources_df, "source_id")
        .join(severity_df, "severity_id")
        .filter(F.col("severity_code") >= 3)
        .groupBy("source_ip", "hostname", "source_type")
        .agg(
            F.count("*").alias("attack_count"),
            F.avg("risk_score").alias("avg_risk"),
            F.max(F.col("severity_code")).alias("max_severity"),
            F.min("event_timestamp").alias("first_seen"),
            F.max("event_timestamp").alias("last_seen"),
        )
        .orderBy(F.desc("attack_count"))
        .limit(20)
    )
    top_attackers.show(truncate=False)

    # ── 4. Hourly Event Trend (Time-Series) ──────────────────
    print("\n📈 4. Hourly Event Trend")
    hourly_trend = (
        events_df
        .withColumn("event_hour", F.date_trunc("hour", "event_timestamp"))
        .groupBy("event_hour")
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk"),
            F.sum(F.when(F.col("event_action") == "blocked", 1).otherwise(0))
                .alias("blocked_count"),
        )
        .orderBy("event_hour")
    )
    hourly_trend.show(30, truncate=False)

    # ── 5. User Risk Scoring ────────────────────────────────
    print("\n👤 5. User Risk Scoring")
    window_spec = Window.orderBy(F.desc("user_risk_score"))

    user_risk = (
        events_df
        .join(users_df, "user_id")
        .filter(~F.col("is_service_account"))
        .groupBy("username", "department", "privilege_level")
        .agg(
            F.count("*").alias("total_events"),
            F.avg("risk_score").alias("avg_risk"),
            F.max("risk_score").alias("max_risk"),
            F.countDistinct("threat_id").alias("distinct_threats"),
        )
        .withColumn(
            "user_risk_score",
            F.round(
                F.col("avg_risk") * 0.4 +
                F.col("max_risk") * 0.3 +
                F.col("distinct_threats") * 5 * 0.3,
                2
            )
        )
        .withColumn("risk_rank", F.dense_rank().over(window_spec))
        .orderBy(F.desc("user_risk_score"))
    )
    user_risk.show(truncate=False)

    # ── 6. Save results back to warehouse ────────────────────
    print("\n💾 Saving aggregated results...")
    threat_agg.write.jdbc(
        jdbc_url, "spark_threat_aggregation",
        mode="overwrite", properties=jdbc_props
    )
    print("✅ Batch analysis complete!")

    spark.stop()


if __name__ == "__main__":
    main()
