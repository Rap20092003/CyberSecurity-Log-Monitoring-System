"""
Performance Benchmark — Query profiling and throughput testing.

Usage:
    python performance/benchmark.py
"""

import time
import statistics
import json
from datetime import datetime
from typing import Callable

from sqlalchemy import create_engine, text

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from etl.config import config


class QueryBenchmark:
    """Benchmark SQL query performance."""

    def __init__(self):
        self.engine = create_engine(config.db.connection_string)
        self.results = []

    def run_query(self, name: str, sql: str, iterations: int = 5) -> dict:
        """Run a query multiple times and collect timing stats."""
        timings = []

        for i in range(iterations):
            start = time.perf_counter()
            with self.engine.connect() as conn:
                result = conn.execute(text(sql))
                rows = result.fetchall()
            elapsed = (time.perf_counter() - start) * 1000  # ms

            timings.append(elapsed)
            print(f"  Run {i+1}/{iterations}: {elapsed:.2f}ms ({len(rows)} rows)")

        stats = {
            "name": name,
            "iterations": iterations,
            "min_ms": round(min(timings), 2),
            "max_ms": round(max(timings), 2),
            "mean_ms": round(statistics.mean(timings), 2),
            "median_ms": round(statistics.median(timings), 2),
            "p95_ms": round(sorted(timings)[int(len(timings) * 0.95)], 2),
            "stddev_ms": round(statistics.stdev(timings), 2) if len(timings) > 1 else 0,
            "row_count": len(rows),
        }

        self.results.append(stats)
        return stats

    def benchmark_suite(self):
        """Run the full benchmark suite."""
        print("=" * 60)
        print("QUERY BENCHMARK SUITE")
        print(f"Time: {datetime.now()}")
        print("=" * 60)

        benchmarks = {
            "Simple Count": """
                SELECT COUNT(*) FROM fact_security_events
            """,

            "Date Range Filter (Indexed)": """
                SELECT COUNT(*), AVG(risk_score)
                FROM fact_security_events
                WHERE event_timestamp >= NOW() - INTERVAL '7 days'
            """,

            "Join 3 Tables": """
                SELECT f.event_id, t.threat_name, s.source_ip
                FROM fact_security_events f
                JOIN dim_threat t ON f.threat_id = t.threat_id
                JOIN dim_source s ON f.source_id = s.source_id
                LIMIT 1000
            """,

            "Aggregation with Group By": """
                SELECT
                    t.threat_category,
                    COUNT(*) AS cnt,
                    AVG(f.risk_score) AS avg_risk
                FROM fact_security_events f
                JOIN dim_threat t ON f.threat_id = t.threat_id
                GROUP BY t.threat_category
            """,

            "Window Function (Top N)": """
                SELECT * FROM (
                    SELECT
                        s.source_ip,
                        f.risk_score,
                        ROW_NUMBER() OVER (
                            PARTITION BY s.source_type
                            ORDER BY f.risk_score DESC
                        ) AS rn
                    FROM fact_security_events f
                    JOIN dim_source s ON f.source_id = s.source_id
                ) sub WHERE rn <= 10
            """,

            "CTE with Recursive": """
                WITH RECURSIVE threat_chain AS (
                    SELECT event_id, source_id, destination_id,
                           event_timestamp, 1 AS hop
                    FROM fact_security_events
                    WHERE event_type = 'alert'
                    LIMIT 10
                    UNION ALL
                    SELECT f.event_id, f.source_id, f.destination_id,
                           f.event_timestamp, tc.hop + 1
                    FROM fact_security_events f
                    JOIN threat_chain tc
                        ON f.source_id = tc.destination_id
                    WHERE tc.hop < 3
                      AND f.event_timestamp > tc.event_timestamp
                    LIMIT 100
                )
                SELECT * FROM threat_chain
            """,

            "Materialized View Read": """
                SELECT * FROM mv_hourly_event_summary
                ORDER BY event_hour DESC LIMIT 100
            """,

            "JSONB Query": """
                SELECT event_id,
                       parsed_payload->>'source_ip' AS src,
                       parsed_payload->>'threat_name' AS threat
                FROM fact_security_events
                WHERE parsed_payload @> '{"severity": "Critical"}'
                LIMIT 100
            """,
        }

        for name, sql in benchmarks.items():
            print(f"\n📊 {name}")
            print("-" * 40)
            try:
                self.run_query(name, sql)
            except Exception as e:
                print(f"  ❌ Error: {e}")

        self._print_summary()
        self._save_results()

    def _print_summary(self):
        """Print a summary table of all results."""
        print("\n" + "=" * 80)
        print("BENCHMARK SUMMARY")
        print("=" * 80)
        print(f"{'Query':<35} {'Mean':>8} {'P95':>8} {'Rows':>8}")
        print("-" * 80)
        for r in self.results:
            print(f"{r['name']:<35} {r['mean_ms']:>7.1f}ms {r['p95_ms']:>7.1f}ms {r['row_count']:>8}")

    def _save_results(self):
        """Save results to JSON file."""
        output = {
            "timestamp": datetime.now().isoformat(),
            "database": config.db.connection_string.split("@")[1] if "@" in config.db.connection_string else "local",
            "results": self.results,
        }
        outfile = "performance/benchmark_results.json"
        with open(outfile, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n💾 Results saved to {outfile}")


if __name__ == "__main__":
    bench = QueryBenchmark()
    bench.benchmark_suite()
