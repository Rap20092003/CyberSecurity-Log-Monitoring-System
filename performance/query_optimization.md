# Performance Tuning & Optimization Guide
## Cybersecurity Log Monitoring System

---

## 1. PostgreSQL Query Optimization

### Connection Pooling
```ini
# postgresql.conf
max_connections = 100
shared_buffers = 4GB              # 25% of system RAM
effective_cache_size = 12GB       # 75% of system RAM
work_mem = 256MB                  # Per-operation sort memory
maintenance_work_mem = 1GB        # For VACUUM, CREATE INDEX
```

### Write-Ahead Log (WAL) Tuning
```ini
wal_level = replica
max_wal_size = 4GB
min_wal_size = 1GB
checkpoint_completion_target = 0.9
wal_compression = on
```

### Parallel Query Execution
```ini
max_parallel_workers_per_gather = 4
max_parallel_workers = 8
parallel_tuple_cost = 0.01
parallel_setup_cost = 100
```

### Autovacuum Tuning (High-Ingest Tables)
```ini
autovacuum_max_workers = 4
autovacuum_naptime = 30s
autovacuum_vacuum_threshold = 1000
autovacuum_analyze_threshold = 500
autovacuum_vacuum_scale_factor = 0.05
```

---

## 2. Query Optimization Patterns

### Use EXPLAIN ANALYZE for profiling
```sql
EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT)
SELECT f.*, t.threat_name
FROM fact_security_events f
JOIN dim_threat t ON f.threat_id = t.threat_id
WHERE f.event_timestamp >= NOW() - INTERVAL '1 day'
  AND f.severity_id >= 4;
```

### Anti-Pattern Fixes

| Anti-Pattern | Fix | Impact |
|-------------|-----|--------|
| `SELECT *` | Select needed columns | -30% I/O |
| Missing index on FK | Add B-Tree index | -90% scan time |
| Correlated subquery | Rewrite as JOIN/CTE | -80% execution |
| `NOT IN (subquery)` | Use `NOT EXISTS` | Handles NULLs, faster |
| Unpartitioned large table | Range partition by month | -95% scan for date queries |
| No LIMIT on explore queries | Always add LIMIT | Prevents runaway |

---

## 3. Spark Performance Tuning

### Memory Configuration
| Parameter | Development | Production |
|-----------|-------------|------------|
| `spark.driver.memory` | 2g | 4g |
| `spark.executor.memory` | 2g | 8g |
| `spark.executor.cores` | 2 | 4 |
| `spark.sql.shuffle.partitions` | 8 | 200 |

### Optimization Techniques
- **Adaptive Query Execution (AQE)**: Auto-coalesce shuffle partitions
- **Broadcast Join**: Use for dimension tables < 100MB
- **Predicate Pushdown**: Filter early at source
- **Partition Pruning**: Align DataFrame partitions with data layout
- **Caching**: `.cache()` or `.persist()` for reused DataFrames

---

## 4. Kafka Tuning

### Producer Config
```properties
batch.size=32768
linger.ms=20
compression.type=lz4
acks=1
buffer.memory=67108864
```

### Consumer Config
```properties
fetch.min.bytes=50000
max.poll.records=500
auto.offset.reset=earliest
enable.auto.commit=false
```

---

## 5. Dashboard Performance

### Streamlit Caching
- Use `@st.cache_data` for data queries (TTL = 300s)
- Use `@st.cache_resource` for DB connections
- Serve aggregated data via materialized views

### Plotly Optimization
- Limit data points to < 10,000 per chart
- Use `scattergl` for large scatter plots
- Aggregate before plotting (hourly/daily)

---

## 6. Monitoring KPIs

| Metric | Target | Alert Threshold |
|--------|--------|-----------------|
| ETL throughput | > 10K events/sec | < 5K events/sec |
| Query P95 latency | < 500ms | > 2s |
| Dashboard load time | < 3s | > 5s |
| MV refresh time | < 30s | > 2 min |
| Kafka consumer lag | < 1000 msgs | > 10,000 msgs |
| Storage growth/day | < 5GB | > 20GB |
