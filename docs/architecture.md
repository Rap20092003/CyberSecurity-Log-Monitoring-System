# Architecture Diagram
## Cybersecurity Log Monitoring System

---

## System Architecture

```mermaid
flowchart TB
    subgraph Sources["📥 Log Sources"]
        FW["🔥 Firewalls<br/>FortiGate, pfSense"]
        IDS["🔍 IDS/IPS<br/>Snort, Suricata"]
        EP["💻 Endpoints<br/>CrowdStrike, Defender"]
        CL["☁️ Cloud<br/>AWS GuardDuty"]
        EM["📧 Email<br/>O365, Gmail"]
        DB["🗄️ Databases<br/>PostgreSQL, MySQL"]
    end

    subgraph Ingestion["🔄 Ingestion Layer"]
        KF["Apache Kafka<br/>Message Broker"]
        SY["Syslog<br/>RFC 3164/5424"]
    end

    subgraph Processing["⚡ Processing Layer"]
        direction TB
        ETL["Python ETL<br/>Extract → Transform → Load"]
        SPB["Spark Batch<br/>Historical Analysis"]
        SPS["Spark Streaming<br/>Real-Time Detection"]
        AD["Anomaly Detection<br/>Z-Score, K-Means"]
    end

    subgraph Storage["🏛️ Storage Layer"]
        direction TB
        PG["PostgreSQL<br/>Star/Snowflake Schema"]
        SF["Snowflake<br/>VARIANT, Clustering"]
        MV["Materialized Views<br/>Pre-aggregated KPIs"]
    end

    subgraph Security["🔒 Security Layer"]
        RBAC["RBAC<br/>5 Role Hierarchy"]
        MASK["Data Masking<br/>IP, Username, Logs"]
        RLS["Row-Level Security<br/>Time + Severity Filters"]
        GOV["Governance<br/>Classification, Compliance"]
    end

    subgraph Analytics["📊 Analytics Layer"]
        ST["Streamlit Dashboard<br/>3 Interactive Pages"]
        RT["Real-Time Monitor<br/>Live Event Feed"]
        TA["Threat Analytics<br/>MITRE ATT&CK Heatmap"]
        ES["Executive Summary<br/>Security Posture Gauges"]
    end

    subgraph Orchestration["🎵 Orchestration"]
        AF["Apache Airflow<br/>15-min Schedule"]
        DC["Docker Compose<br/>6 Services"]
    end

    Sources --> Ingestion
    FW & IDS & EP --> SY
    CL & EM & DB --> KF

    Ingestion --> Processing
    KF --> SPS
    SY --> ETL

    Processing --> Storage
    ETL --> PG
    SPB --> PG
    SPS --> PG
    AD --> PG
    PG --> MV

    Storage --> Security
    Security --> Analytics

    ST --> RT & TA & ES

    AF -.->|orchestrates| ETL
    AF -.->|triggers| SPB
    DC -.->|manages| PG & KF & ST

    style Sources fill:#1A2332,stroke:#00D4FF,color:#FAFAFA
    style Ingestion fill:#1A2332,stroke:#8B5CF6,color:#FAFAFA
    style Processing fill:#1A2332,stroke:#4A9EFF,color:#FAFAFA
    style Storage fill:#1A2332,stroke:#00E676,color:#FAFAFA
    style Security fill:#1A2332,stroke:#FF4444,color:#FAFAFA
    style Analytics fill:#1A2332,stroke:#FFD700,color:#FAFAFA
    style Orchestration fill:#1A2332,stroke:#FF8C00,color:#FAFAFA
```

---

## Data Flow Diagram

```mermaid
flowchart LR
    A["Raw Logs<br/>(Syslog, JSON, CSV, XML)"] -->|Extract| B["Parsed Records<br/>(Multi-format Parser)"]
    B -->|Transform| C["Canonical Events<br/>(Threat Classification, GeoIP, Dedup)"]
    C -->|Load| D["Data Warehouse<br/>(PostgreSQL Star Schema)"]
    D -->|Aggregate| E["Materialized Views<br/>(Hourly/Daily KPIs)"]
    E -->|Query| F["Streamlit Dashboard<br/>(Interactive Visualizations)"]

    G["Kafka Stream"] -->|Spark Streaming| H["Real-Time Alerts<br/>(Critical Event Detection)"]
    D -->|Spark Batch| I["Anomaly Detection<br/>(Z-Score, K-Means, Spikes)"]

    style A fill:#2D1B69,stroke:#8B5CF6,color:#FAFAFA
    style D fill:#1B3A4B,stroke:#00D4FF,color:#FAFAFA
    style F fill:#1B4B2A,stroke:#00E676,color:#FAFAFA
    style H fill:#4B1B1B,stroke:#FF4444,color:#FAFAFA
```

---

## Star Schema ERD

```mermaid
erDiagram
    FACT_SECURITY_EVENTS ||--o{ DIM_TIME : "time_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_SOURCE : "source_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_THREAT : "threat_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_SEVERITY : "severity_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_USER : "user_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_DESTINATION : "destination_id"

    FACT_SECURITY_EVENTS {
        int event_id PK
        timestamp event_timestamp
        varchar event_type
        int risk_score
        bigint bytes_in
        jsonb parsed_payload
    }

    DIM_SOURCE {
        int source_id PK
        varchar source_ip
        varchar hostname
        varchar source_type
    }

    DIM_THREAT {
        int threat_id PK
        varchar threat_name
        varchar threat_category
        varchar mitre_tactic_id
    }

    DIM_SEVERITY {
        int severity_id PK
        varchar severity_name
        int severity_code
    }
```

---

## Technology Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Ingestion** | Apache Kafka, Syslog | Real-time log collection |
| **Processing** | Python ETL, Apache Spark | Batch + stream processing |
| **Storage** | PostgreSQL, Snowflake | Relational + cloud warehouse |
| **Analytics** | Streamlit, Plotly | Interactive dashboards |
| **Orchestration** | Apache Airflow | Pipeline scheduling |
| **Security** | RBAC, Masking, RLS | Data access governance |
| **Containers** | Docker Compose | Service orchestration |
