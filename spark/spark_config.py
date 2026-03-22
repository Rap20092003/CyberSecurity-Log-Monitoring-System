"""
Spark Configuration — Session builder with tuning parameters.
"""

import os
from pyspark.sql import SparkSession


def get_spark_session(app_name: str = "CyberSecurityLogProcessing") -> SparkSession:
    """Build a configured SparkSession for security log processing."""
    return (
        SparkSession.builder
        .appName(app_name)
        .master(os.getenv("SPARK_MASTER", "local[*]"))

        # Memory & core configuration
        .config("spark.driver.memory", os.getenv("SPARK_DRIVER_MEMORY", "2g"))
        .config("spark.executor.memory", os.getenv("SPARK_EXECUTOR_MEMORY", "2g"))
        .config("spark.executor.cores", "2")

        # Shuffle optimization
        .config("spark.sql.shuffle.partitions",
                os.getenv("SPARK_SHUFFLE_PARTITIONS", "8"))
        .config("spark.sql.adaptive.enabled", "true")
        .config("spark.sql.adaptive.coalescePartitions.enabled", "true")

        # Serialization
        .config("spark.serializer", "org.apache.spark.serializer.KryoSerializer")
        .config("spark.kryoserializer.buffer.max", "512m")

        # Kafka integration
        .config("spark.jars.packages",
                "org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.0")

        # PostgreSQL JDBC
        .config("spark.jars.packages",
                "org.postgresql:postgresql:42.7.1")

        # Checkpoint
        .config("spark.sql.streaming.checkpointLocation",
                "/tmp/spark-checkpoints/cybersecurity")

        .getOrCreate()
    )
