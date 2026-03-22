"""
Spark Structured Streaming — Real-time log ingestion from Kafka.

Consumes raw security logs from Kafka, applies transformations,
detects anomalies in real-time, and writes to both the warehouse
and an alerts topic.

Usage:
    spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.0 \
        spark/streaming.py
"""

import os
import sys
from pyspark.sql import functions as F
from pyspark.sql.types import (
    StructType, StructField, StringType, IntegerType,
    DoubleType, TimestampType, LongType
)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from spark.spark_config import get_spark_session

# ── Schema for incoming JSON log messages ────────────────────
LOG_SCHEMA = StructType([
    StructField("timestamp", StringType(), True),
    StructField("source_ip", StringType(), True),
    StructField("dest_ip", StringType(), True),
    StructField("dest_port", IntegerType(), True),
    StructField("protocol", StringType(), True),
    StructField("event_type", StringType(), True),
    StructField("action", StringType(), True),
    StructField("outcome", StringType(), True),
    StructField("threat_category", StringType(), True),
    StructField("threat_name", StringType(), True),
    StructField("severity", StringType(), True),
    StructField("risk_score", DoubleType(), True),
    StructField("username", StringType(), True),
    StructField("bytes_in", LongType(), True),
    StructField("bytes_out", LongType(), True),
    StructField("packets", IntegerType(), True),
    StructField("duration_ms", IntegerType(), True),
    StructField("message", StringType(), True),
])


def main():
    spark = get_spark_session("SecurityStreamProcessing")
    spark.sparkContext.setLogLevel("WARN")

    kafka_broker = os.getenv("KAFKA_BROKER", "localhost:9092")
    input_topic = os.getenv("KAFKA_TOPIC_LOGS", "security-raw-logs")
    alert_topic = os.getenv("KAFKA_TOPIC_ALERTS", "security-alerts")

    # ── Read from Kafka ──────────────────────────────────────
    raw_stream = (
        spark.readStream
        .format("kafka")
        .option("kafka.bootstrap.servers", kafka_broker)
        .option("subscribe", input_topic)
        .option("startingOffsets", "latest")
        .option("failOnDataLoss", "false")
        .load()
    )

    # ── Parse JSON messages ──────────────────────────────────
    parsed_stream = (
        raw_stream
        .selectExpr("CAST(value AS STRING) as json_str")
        .select(F.from_json(F.col("json_str"), LOG_SCHEMA).alias("data"))
        .select("data.*")
        .withColumn("event_timestamp",
                    F.to_timestamp("timestamp", "yyyy-MM-dd'T'HH:mm:ss'Z'"))
        .withColumn("ingestion_time", F.current_timestamp())
    )

    # ── Enrich with severity classification ──────────────────
    enriched_stream = (
        parsed_stream
        .withColumn("severity_level",
            F.when(F.col("risk_score") >= 85, "Critical")
             .when(F.col("risk_score") >= 70, "High")
             .when(F.col("risk_score") >= 50, "Medium")
             .when(F.col("risk_score") >= 30, "Low")
             .otherwise("Info")
        )
        .withColumn("is_critical",
            F.col("risk_score") >= 85
        )
    )

    # ── Windowed Aggregation: Events per 5-minute window ─────
    windowed_stats = (
        enriched_stream
        .withWatermark("event_timestamp", "10 minutes")
        .groupBy(
            F.window("event_timestamp", "5 minutes", "1 minute"),
            "threat_category",
            "severity_level",
        )
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk"),
            F.max("risk_score").alias("max_risk"),
            F.countDistinct("source_ip").alias("unique_sources"),
            F.sum("bytes_in").alias("total_bytes_in"),
        )
    )

    # ── Critical Alert Detection ─────────────────────────────
    critical_alerts = (
        enriched_stream
        .filter(F.col("is_critical") == True)
        .select(
            F.to_json(F.struct("*")).alias("value")
        )
    )

    # ── Output 1: Console for debugging ──────────────────────
    console_query = (
        windowed_stats.writeStream
        .outputMode("update")
        .format("console")
        .option("truncate", "false")
        .trigger(processingTime="30 seconds")
        .queryName("security_console_monitor")
        .start()
    )

    # ── Output 2: Critical alerts to Kafka ───────────────────
    alert_query = (
        critical_alerts.writeStream
        .format("kafka")
        .option("kafka.bootstrap.servers", kafka_broker)
        .option("topic", alert_topic)
        .option("checkpointLocation", "/tmp/spark-checkpoints/alerts")
        .trigger(processingTime="10 seconds")
        .queryName("critical_alert_publisher")
        .start()
    )

    # ── Output 3: All events to PostgreSQL via foreachBatch ──
    def write_to_postgres(batch_df, batch_id):
        """Write micro-batch to PostgreSQL warehouse."""
        if batch_df.isEmpty():
            return
        (
            batch_df
            .select(
                "event_timestamp", "source_ip", "dest_ip", "dest_port",
                "protocol", "event_type", "action", "outcome",
                "threat_category", "severity_level", "risk_score",
                "username", "bytes_in", "bytes_out", "message",
            )
            .write
            .format("jdbc")
            .option("url", f"jdbc:postgresql://{os.getenv('POSTGRES_HOST', 'localhost')}:5432/security_logs")
            .option("dbtable", "streaming_events")
            .option("user", os.getenv("POSTGRES_USER", "secops"))
            .option("password", os.getenv("POSTGRES_PASSWORD", "changeme_secops_2026"))
            .option("driver", "org.postgresql.Driver")
            .mode("append")
            .save()
        )
        print(f"📥 Batch {batch_id}: Wrote {batch_df.count()} events to warehouse")

    warehouse_query = (
        enriched_stream.writeStream
        .foreachBatch(write_to_postgres)
        .option("checkpointLocation", "/tmp/spark-checkpoints/warehouse")
        .trigger(processingTime="30 seconds")
        .queryName("warehouse_writer")
        .start()
    )

    print("🚀 Streaming pipeline started. Waiting for termination...")
    spark.streams.awaitAnyTermination()


if __name__ == "__main__":
    main()
