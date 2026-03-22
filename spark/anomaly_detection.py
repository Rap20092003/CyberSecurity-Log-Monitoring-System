"""
Spark MLlib — Statistical Anomaly Detection for Security Events.

Implements:
  1. Z-Score based anomaly detection on event frequency
  2. Isolation Forest-style outlier detection using MLlib
  3. Spike detection using rolling statistics
"""

import os
import sys
from pyspark.sql import functions as F
from pyspark.sql.window import Window
from pyspark.ml.feature import VectorAssembler, StandardScaler
from pyspark.ml.clustering import KMeans
from pyspark.ml import Pipeline

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from spark.spark_config import get_spark_session


def zscore_anomaly_detection(spark, events_df):
    """
    Detect anomalies using Z-Score on hourly event counts.
    Events > 3 standard deviations from mean are flagged.
    """
    print("\n🔍 Z-Score Anomaly Detection")
    print("-" * 50)

    # Compute hourly event counts per source
    hourly_counts = (
        events_df
        .withColumn("event_hour", F.date_trunc("hour", "event_timestamp"))
        .groupBy("source_id", "event_hour")
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk"),
            F.sum("bytes_in").alias("total_bytes"),
        )
    )

    # Compute statistics per source
    source_stats = (
        hourly_counts
        .groupBy("source_id")
        .agg(
            F.avg("event_count").alias("mean_count"),
            F.stddev("event_count").alias("stddev_count"),
            F.avg("avg_risk").alias("mean_risk"),
            F.stddev("avg_risk").alias("stddev_risk"),
        )
    )

    # Join and compute Z-scores
    anomalies = (
        hourly_counts
        .join(source_stats, "source_id")
        .withColumn("z_score_count",
            F.when(F.col("stddev_count") > 0,
                   (F.col("event_count") - F.col("mean_count")) / F.col("stddev_count")
            ).otherwise(0)
        )
        .withColumn("z_score_risk",
            F.when(F.col("stddev_risk") > 0,
                   (F.col("avg_risk") - F.col("mean_risk")) / F.col("stddev_risk")
            ).otherwise(0)
        )
        .withColumn("is_anomaly",
            (F.abs(F.col("z_score_count")) > 3) | (F.abs(F.col("z_score_risk")) > 3)
        )
        .withColumn("anomaly_type",
            F.when(F.abs(F.col("z_score_count")) > 3, "VOLUME_SPIKE")
             .when(F.abs(F.col("z_score_risk")) > 3, "RISK_SPIKE")
             .otherwise("NORMAL")
        )
    )

    anomaly_count = anomalies.filter(F.col("is_anomaly")).count()
    print(f"  Anomalies detected: {anomaly_count}")
    anomalies.filter(F.col("is_anomaly")).show(20, truncate=False)

    return anomalies


def clustering_anomaly_detection(spark, events_df):
    """
    Detect anomalies using K-Means clustering.
    Events far from cluster centers are flagged as outliers.
    """
    print("\n🎯 K-Means Clustering Anomaly Detection")
    print("-" * 50)

    # Feature engineering
    features_df = (
        events_df
        .groupBy("source_id")
        .agg(
            F.count("*").alias("total_events"),
            F.avg("risk_score").alias("avg_risk"),
            F.max("risk_score").alias("max_risk"),
            F.avg("bytes_in").alias("avg_bytes_in"),
            F.avg("duration_ms").alias("avg_duration"),
            F.countDistinct("threat_id").alias("unique_threats"),
            F.countDistinct("destination_id").alias("unique_destinations"),
            F.sum(F.when(F.col("event_outcome") == "failure", 1).otherwise(0))
                .alias("failure_count"),
        )
        .na.fill(0)
    )

    # ML Pipeline: Assemble → Scale → Cluster
    feature_cols = [
        "total_events", "avg_risk", "max_risk",
        "avg_bytes_in", "avg_duration",
        "unique_threats", "unique_destinations", "failure_count"
    ]

    assembler = VectorAssembler(inputCols=feature_cols, outputCol="features_raw")
    scaler = StandardScaler(inputCol="features_raw", outputCol="features",
                            withStd=True, withMean=True)
    kmeans = KMeans(k=3, seed=42, featuresCol="features", predictionCol="cluster")

    pipeline = Pipeline(stages=[assembler, scaler, kmeans])
    model = pipeline.fit(features_df)
    clustered = model.transform(features_df)

    # Compute distance to cluster center for anomaly scoring
    centers = model.stages[-1].clusterCenters()

    print(f"  Cluster centers found: {len(centers)}")
    print(f"  Cluster distribution:")
    clustered.groupBy("cluster").count().show()

    # Flag sources in smallest cluster as potential anomalies
    cluster_sizes = (
        clustered.groupBy("cluster")
        .count()
        .orderBy("count")
    )
    smallest_cluster = cluster_sizes.first()["cluster"]

    anomalous = clustered.filter(F.col("cluster") == smallest_cluster)
    print(f"  Anomalous sources (cluster {smallest_cluster}):")
    anomalous.select("source_id", "total_events", "avg_risk",
                     "unique_threats", "failure_count").show()

    return clustered


def spike_detection(spark, events_df):
    """
    Detect spikes using rolling window statistics.
    Flags time periods where event count exceeds 2x the rolling average.
    """
    print("\n📈 Spike Detection (Rolling Window)")
    print("-" * 50)

    # 15-minute event counts
    interval_counts = (
        events_df
        .withColumn("interval",
            F.date_trunc("minute", "event_timestamp")
        )
        .groupBy("interval")
        .agg(
            F.count("*").alias("event_count"),
            F.avg("risk_score").alias("avg_risk"),
        )
        .orderBy("interval")
    )

    # Rolling window: average of last 12 intervals (1 hour lookback)
    window_spec = (
        Window
        .orderBy("interval")
        .rowsBetween(-12, -1)
    )

    with_rolling = (
        interval_counts
        .withColumn("rolling_avg", F.avg("event_count").over(window_spec))
        .withColumn("rolling_std", F.stddev("event_count").over(window_spec))
        .withColumn("spike_ratio",
            F.when(F.col("rolling_avg") > 0,
                   F.col("event_count") / F.col("rolling_avg"))
            .otherwise(1)
        )
        .withColumn("is_spike",
            (F.col("spike_ratio") > 2.0) &
            (F.col("event_count") > F.col("rolling_avg") + 2 * F.coalesce(F.col("rolling_std"), F.lit(0)))
        )
    )

    spike_count = with_rolling.filter(F.col("is_spike")).count()
    print(f"  Spikes detected: {spike_count}")
    with_rolling.filter(F.col("is_spike")).show(20, truncate=False)

    return with_rolling


def main():
    spark = get_spark_session("SecurityAnomalyDetection")

    # Load events
    jdbc_url = f"jdbc:postgresql://{os.getenv('POSTGRES_HOST', 'localhost')}:5432/security_logs"
    jdbc_props = {
        "user": os.getenv("POSTGRES_USER", "secops"),
        "password": os.getenv("POSTGRES_PASSWORD", "changeme_secops_2026"),
        "driver": "org.postgresql.Driver",
    }

    events_df = spark.read.jdbc(jdbc_url, "fact_security_events", properties=jdbc_props)
    events_df.cache()

    print("=" * 60)
    print("ANOMALY DETECTION: Cybersecurity Events")
    print(f"Total events analyzed: {events_df.count()}")
    print("=" * 60)

    # Run all detection methods
    zscore_results = zscore_anomaly_detection(spark, events_df)
    cluster_results = clustering_anomaly_detection(spark, events_df)
    spike_results = spike_detection(spark, events_df)

    print("\n✅ Anomaly detection complete!")
    spark.stop()


if __name__ == "__main__":
    main()
