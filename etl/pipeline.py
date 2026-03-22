"""
ETL Pipeline Orchestrator — End-to-end extract → transform → load.

Usage:
    python -m etl.pipeline --source sample_data/
    python -m etl.pipeline --source sample_data/firewall_logs.json
"""

import argparse
import logging
import sys
import time
from datetime import datetime
from pathlib import Path

from etl.config import config
from etl.extract import extract_file, extract_directory
from etl.transform import transform_batch
from etl.load import WarehouseLoader

# ── Logging setup ────────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, config.log_level),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("etl.pipeline")


class ETLPipeline:
    """Orchestrates the full ETL workflow."""

    def __init__(self):
        self.loader = WarehouseLoader()
        self.stats = {
            "extracted": 0,
            "transformed": 0,
            "loaded": 0,
            "errors": 0,
            "duplicates_removed": 0,
            "start_time": None,
            "end_time": None,
        }

    def run(self, source_path: str, batch_size: int | None = None) -> dict:
        """Execute the full ETL pipeline."""
        self.stats["start_time"] = datetime.now()
        batch_size = batch_size or config.batch_size
        batch_id = f"ETL-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

        path = Path(source_path)
        logger.info("=" * 60)
        logger.info("ETL Pipeline Started")
        logger.info("Source: %s", path)
        logger.info("Batch ID: %s", batch_id)
        logger.info("Batch Size: %d", batch_size)
        logger.info("=" * 60)

        # Health check
        if not self.loader.health_check():
            logger.error("Database unreachable — aborting pipeline")
            self.stats["errors"] += 1
            return self.stats

        # ── EXTRACT ──────────────────────────────────────────
        logger.info("Phase 1/3: EXTRACT")
        raw_records = []

        try:
            if path.is_dir():
                for record in extract_directory(path):
                    raw_records.append(record)
            elif path.is_file():
                for record in extract_file(path):
                    raw_records.append(record)
            else:
                logger.error("Source path does not exist: %s", path)
                self.stats["errors"] += 1
                return self.stats
        except Exception as e:
            logger.error("Extraction failed: %s", e)
            self.stats["errors"] += 1
            return self.stats

        self.stats["extracted"] = len(raw_records)
        logger.info("Extracted %d raw records", len(raw_records))

        # ── TRANSFORM ────────────────────────────────────────
        logger.info("Phase 2/3: TRANSFORM")
        transformed = transform_batch(raw_records)
        self.stats["transformed"] = len(transformed)
        self.stats["duplicates_removed"] = len(raw_records) - len(transformed)
        logger.info("Transformed %d records (%d duplicates removed)",
                     len(transformed), self.stats["duplicates_removed"])

        # ── LOAD ─────────────────────────────────────────────
        logger.info("Phase 3/3: LOAD")
        try:
            loaded = self.loader.bulk_insert_events(transformed, batch_id)
            self.stats["loaded"] = loaded
            logger.info("Loaded %d records", loaded)

            # Refresh materialized views
            self.loader.refresh_materialized_views()
        except Exception as e:
            logger.error("Load failed: %s", e)
            self.stats["errors"] += 1

        # ── SUMMARY ──────────────────────────────────────────
        self.stats["end_time"] = datetime.now()
        duration = (self.stats["end_time"] - self.stats["start_time"]).total_seconds()

        logger.info("=" * 60)
        logger.info("ETL Pipeline Complete")
        logger.info("Duration: %.2f seconds", duration)
        logger.info("Extracted: %d | Transformed: %d | Loaded: %d",
                     self.stats["extracted"], self.stats["transformed"],
                     self.stats["loaded"])
        logger.info("Duplicates Removed: %d | Errors: %d",
                     self.stats["duplicates_removed"], self.stats["errors"])
        logger.info("=" * 60)

        return self.stats


def main():
    parser = argparse.ArgumentParser(description="Cybersecurity Log ETL Pipeline")
    parser.add_argument("--source", required=True,
                        help="Path to log file or directory")
    parser.add_argument("--batch-size", type=int, default=None,
                        help=f"Records per insert batch (default: {config.batch_size})")

    args = parser.parse_args()

    pipeline = ETLPipeline()
    stats = pipeline.run(args.source, args.batch_size)

    if stats["errors"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
