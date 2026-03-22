# Data Warehouse Schema Diagrams

## Star Schema

```mermaid
erDiagram
    FACT_SECURITY_EVENTS ||--o{ DIM_TIME : "time_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_SOURCE : "source_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_THREAT : "threat_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_SEVERITY : "severity_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_USER : "user_id"
    FACT_SECURITY_EVENTS ||--o{ DIM_DESTINATION : "destination_id"

    FACT_SECURITY_EVENTS {
        bigserial event_id PK
        uuid event_uuid
        int time_id FK
        int source_id FK
        int threat_id FK
        int severity_id FK
        int user_id FK
        int destination_id FK
        timestamp event_timestamp
        varchar event_type
        varchar event_action
        varchar event_outcome
        bigint bytes_in
        bigint bytes_out
        int packet_count
        int duration_ms
        int attempt_count
        decimal risk_score
        text raw_log
        jsonb parsed_payload
        timestamp ingestion_timestamp
    }

    DIM_TIME {
        serial time_id PK
        timestamp full_timestamp
        date date_value
        int year
        int quarter
        int month
        varchar month_name
        int hour
        boolean is_weekend
        varchar shift
    }

    DIM_SOURCE {
        serial source_id PK
        inet source_ip
        varchar hostname
        varchar source_type
        varchar vendor
        varchar location
        boolean is_critical
    }

    DIM_THREAT {
        serial threat_id PK
        varchar threat_name
        varchar threat_category
        varchar mitre_tactic_id
        varchar mitre_technique_id
        varchar cve_id
        int risk_score
        boolean is_known_apt
    }

    DIM_SEVERITY {
        serial severity_id PK
        varchar severity_level
        int severity_code
        varchar color_hex
        int sla_response_minutes
        int sla_resolution_hours
    }

    DIM_USER {
        serial user_id PK
        varchar username
        varchar email
        varchar department
        varchar role
        varchar privilege_level
        boolean is_service_account
    }

    DIM_DESTINATION {
        serial destination_id PK
        inet dest_ip
        varchar dest_hostname
        int dest_port
        varchar protocol
        boolean is_external
        varchar geo_country
    }
```

## Snowflake Schema (Normalized Extensions)

```mermaid
erDiagram
    DIM_SOURCE ||--o{ DIM_GEO_LOCATION : "geo_id"
    DIM_SOURCE ||--o{ DIM_OS_DETAILS : "os_id"
    DIM_SOURCE ||--o{ DIM_VENDOR : "vendor_id"
    DIM_THREAT ||--o{ DIM_ATTACK_TECHNIQUE : "technique_id"
    DIM_USER ||--o{ DIM_DEPARTMENT : "department_id"
    DIM_DESTINATION ||--o{ DIM_GEO_LOCATION : "geo_id"

    DIM_GEO_LOCATION {
        serial geo_id PK
        char country_code
        varchar country_name
        varchar city
        decimal latitude
        decimal longitude
        boolean is_high_risk
    }

    DIM_OS_DETAILS {
        serial os_id PK
        varchar os_family
        varchar os_name
        varchar os_version
        boolean is_eol
        varchar patch_level
    }

    DIM_VENDOR {
        serial vendor_id PK
        varchar vendor_name
        varchar product_name
        varchar vendor_type
        varchar support_tier
    }

    DIM_ATTACK_TECHNIQUE {
        serial technique_id PK
        varchar mitre_technique_id
        varchar technique_name
        varchar tactic_id
        varchar tactic_name
        varchar detection_difficulty
    }

    DIM_DEPARTMENT {
        serial department_id PK
        varchar department_name
        varchar division
        varchar classification
        varchar security_clearance
    }
```
