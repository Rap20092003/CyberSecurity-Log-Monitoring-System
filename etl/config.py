"""
ETL Configuration — Environment-based settings for the pipeline.
"""

import os
from dataclasses import dataclass, field
from dotenv import load_dotenv

load_dotenv()


@dataclass
class DatabaseConfig:
    """PostgreSQL connection configuration."""
    host: str = os.getenv("POSTGRES_HOST", "localhost")
    port: int = int(os.getenv("POSTGRES_PORT", "5432"))
    database: str = os.getenv("POSTGRES_DB", "security_logs")
    user: str = os.getenv("POSTGRES_USER", "secops")
    password: str = os.getenv("POSTGRES_PASSWORD", "changeme_secops_2026")

    @property
    def connection_string(self) -> str:
        return f"postgresql+psycopg2://{self.user}:{self.password}@{self.host}:{self.port}/{self.database}"


@dataclass
class KafkaConfig:
    """Kafka broker configuration."""
    broker: str = os.getenv("KAFKA_BROKER", "localhost:9092")
    topic_logs: str = os.getenv("KAFKA_TOPIC_LOGS", "security-raw-logs")
    topic_alerts: str = os.getenv("KAFKA_TOPIC_ALERTS", "security-alerts")
    group_id: str = os.getenv("KAFKA_GROUP_ID", "secops-consumer-group")


@dataclass
class ETLConfig:
    """Master ETL configuration."""
    db: DatabaseConfig = field(default_factory=DatabaseConfig)
    kafka: KafkaConfig = field(default_factory=KafkaConfig)
    batch_size: int = int(os.getenv("ETL_BATCH_SIZE", "500"))
    log_level: str = os.getenv("ETL_LOG_LEVEL", "INFO")
    sample_data_dir: str = os.getenv("SAMPLE_DATA_DIR", "sample_data")


# Singleton config instance
config = ETLConfig()
