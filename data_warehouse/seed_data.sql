-- ============================================================
-- Cybersecurity Log Monitoring System
-- SEED DATA — Sample dimension & fact data for development
-- ============================================================

-- ===================== DIM_SEVERITY =====================
INSERT INTO dim_severity (severity_level, severity_code, color_hex, sla_response_minutes, sla_resolution_hours, escalation_required, description) VALUES
('Critical', 5, '#FF0040', 15,  4,  TRUE,  'Immediate threat to business operations or data breach in progress'),
('High',     4, '#FF6B00', 30,  8,  TRUE,  'Active threat requiring urgent investigation'),
('Medium',   3, '#FFB800', 60,  24, FALSE, 'Potential threat requiring timely investigation'),
('Low',      2, '#00D4AA', 240, 72, FALSE, 'Minor anomaly or policy violation'),
('Info',     1, '#4E8CFF', 480, 168,FALSE, 'Informational event for audit trail');

-- ===================== DIM_GEO_LOCATION =====================
INSERT INTO dim_geo_location (country_code, country_name, region, city, latitude, longitude, timezone, is_high_risk) VALUES
('US', 'United States', 'North America', 'New York',      40.7128,  -74.0060, 'America/New_York',    FALSE),
('US', 'United States', 'North America', 'San Francisco', 37.7749, -122.4194, 'America/Los_Angeles', FALSE),
('GB', 'United Kingdom','Europe',        'London',        51.5074,   -0.1278, 'Europe/London',       FALSE),
('DE', 'Germany',       'Europe',        'Frankfurt',     50.1109,    8.6821, 'Europe/Berlin',       FALSE),
('RU', 'Russia',        'Eastern Europe','Moscow',        55.7558,   37.6173, 'Europe/Moscow',       TRUE),
('CN', 'China',         'East Asia',     'Beijing',       39.9042,  116.4074, 'Asia/Shanghai',       TRUE),
('KP', 'North Korea',   'East Asia',     'Pyongyang',     39.0392,  125.7625, 'Asia/Pyongyang',      TRUE),
('IR', 'Iran',          'Middle East',   'Tehran',        35.6892,   51.3890, 'Asia/Tehran',         TRUE),
('IN', 'India',         'South Asia',    'Mumbai',        19.0760,   72.8777, 'Asia/Kolkata',        FALSE),
('BR', 'Brazil',        'South America', 'São Paulo',    -23.5505,  -46.6333, 'America/Sao_Paulo',   FALSE);

-- ===================== DIM_OS_DETAILS =====================
INSERT INTO dim_os_details (os_family, os_name, os_version, architecture, is_eol, patch_level) VALUES
('Windows', 'Windows Server 2022', '21H2', 'x64',  FALSE, 'KB5034567'),
('Windows', 'Windows Server 2016', '1607', 'x64',  FALSE, 'KB5034119'),
('Windows', 'Windows 11',          '23H2', 'x64',  FALSE, 'KB5034765'),
('Linux',   'Ubuntu Server',       '22.04','x64',  FALSE, '5.15.0-92'),
('Linux',   'CentOS Stream',       '9',    'x64',  FALSE, '5.14.0-362'),
('Linux',   'Red Hat Enterprise',  '9.3',  'x64',  FALSE, '5.14.0-362'),
('macOS',   'macOS Sonoma',        '14.3', 'ARM64',FALSE, '23D56'),
('Network', 'Cisco IOS-XE',        '17.9', NULL,   FALSE, NULL),
('Network', 'Palo Alto PAN-OS',    '11.1', NULL,   FALSE, NULL),
('Network', 'Fortinet FortiOS',    '7.4',  NULL,   FALSE, NULL);

-- ===================== DIM_VENDOR =====================
INSERT INTO dim_vendor (vendor_name, product_name, product_version, vendor_type, support_tier) VALUES
('Palo Alto Networks', 'PA-5200 Series',         '11.1',  'Security', 'Premium'),
('CrowdStrike',        'Falcon Endpoint',         '7.x',   'Endpoint', 'Premium'),
('Splunk',             'Splunk Enterprise',        '9.2',   'SIEM',     'Premium'),
('Fortinet',           'FortiGate 600E',           '7.4',   'Security', 'Standard'),
('Cisco',              'Firepower 4100',           '7.3',   'Security', 'Premium'),
('Microsoft',          'Defender for Endpoint',    '2.x',   'Endpoint', 'Standard'),
('Elastic',            'Elastic Security',         '8.12',  'SIEM',     'Standard'),
('AWS',                'GuardDuty',                '2.x',   'Cloud',    'Standard'),
('Snort',              'Snort IDS',                '3.1',   'Security', 'Community'),
('OSSEC',              'OSSEC HIDS',               '3.7',   'Endpoint', 'Community');

-- ===================== DIM_DEPARTMENT =====================
INSERT INTO dim_department (department_name, division, cost_center, classification, security_clearance, employee_count) VALUES
('Security Operations',  'IT Security',    'CC-SEC-001', 'Restricted',    'Top Secret', 25),
('Network Engineering',  'IT Operations',  'CC-NET-002', 'Confidential',  'Enhanced',   40),
('Software Development', 'Engineering',    'CC-ENG-003', 'Internal',      'Basic',      120),
('Human Resources',      'Corporate',      'CC-HR-004',  'Confidential',  'Enhanced',   30),
('Executive Leadership', 'Corporate',      'CC-EXC-005', 'Restricted',    'Top Secret', 10),
('Finance',              'Corporate',      'CC-FIN-006', 'Confidential',  'Enhanced',   35),
('Customer Support',     'Operations',     'CC-SUP-007', 'Internal',      'Basic',      80),
('Research & Development','Engineering',   'CC-RND-008', 'Restricted',    'Enhanced',   60);

-- ===================== DIM_ATTACK_TECHNIQUE =====================
INSERT INTO dim_attack_technique (mitre_technique_id, technique_name, tactic_id, tactic_name, is_subtechnique, platform, detection_difficulty) VALUES
('T1566',     'Phishing',                    'TA0001', 'Initial Access',       FALSE, 'Windows, Linux, macOS', 'Moderate'),
('T1566.001', 'Spearphishing Attachment',    'TA0001', 'Initial Access',       TRUE,  'Windows, macOS',        'Moderate'),
('T1059',     'Command and Scripting',       'TA0002', 'Execution',            FALSE, 'Windows, Linux, macOS', 'Easy'),
('T1059.001', 'PowerShell',                  'TA0002', 'Execution',            TRUE,  'Windows',               'Easy'),
('T1078',     'Valid Accounts',              'TA0003', 'Persistence',          FALSE, 'Windows, Linux, Cloud', 'Hard'),
('T1110',     'Brute Force',                 'TA0006', 'Credential Access',    FALSE, 'Windows, Linux, Cloud', 'Easy'),
('T1110.001', 'Password Guessing',           'TA0006', 'Credential Access',    TRUE,  'Windows, Linux',        'Easy'),
('T1021',     'Remote Services',             'TA0008', 'Lateral Movement',     FALSE, 'Windows, Linux',        'Moderate'),
('T1071',     'Application Layer Protocol',  'TA0011', 'Command and Control',  FALSE, 'Windows, Linux, macOS', 'Hard'),
('T1048',     'Exfiltration Over Alt Protocol','TA0010','Exfiltration',         FALSE, 'Windows, Linux',        'Hard'),
('T1190',     'Exploit Public-Facing App',   'TA0001', 'Initial Access',       FALSE, 'Windows, Linux, Cloud', 'Moderate'),
('T1053',     'Scheduled Task/Job',          'TA0002', 'Execution',            FALSE, 'Windows, Linux',        'Easy'),
('T1027',     'Obfuscated Files',            'TA0005', 'Defense Evasion',      FALSE, 'Windows, Linux, macOS', 'Hard'),
('T1562',     'Impair Defenses',             'TA0005', 'Defense Evasion',      FALSE, 'Windows, Linux, Cloud', 'Moderate'),
('T1486',     'Data Encrypted for Impact',   'TA0040', 'Impact',              FALSE, 'Windows, Linux',        'Easy');

-- ===================== DIM_SOURCE =====================
INSERT INTO dim_source (source_ip, hostname, source_type, is_critical, geo_id, os_id, vendor_id) VALUES
('10.0.1.1',      'fw-primary-01',   'firewall',    TRUE,  1, NULL, 1),
('10.0.1.2',      'fw-secondary-01', 'firewall',    TRUE,  1, NULL, 4),
('10.0.2.10',     'ids-sensor-01',   'ids',         TRUE,  1, 4,    9),
('10.0.3.100',    'srv-web-01',      'server',      TRUE,  2, 4,    NULL),
('10.0.3.101',    'srv-db-01',       'server',      TRUE,  2, 6,    NULL),
('10.0.4.50',     'ws-dev-001',      'endpoint',    FALSE, 1, 3,    2),
('10.0.4.51',     'ws-dev-002',      'endpoint',    FALSE, 1, 3,    6),
('10.0.4.52',     'ws-hr-001',       'endpoint',    FALSE, 1, 3,    2),
('10.0.5.1',      'sw-core-01',      'switch',      TRUE,  1, 8,    5),
('192.168.1.200', 'cloud-gw-01',     'cloud',       TRUE,  2, NULL, 8);

-- ===================== DIM_USER =====================
INSERT INTO dim_user (username, email, full_name, department, role, privilege_level, is_service_account, department_id) VALUES
('admin.jones',    'admin.jones@secops.local',    'Adam Jones',        'Security Operations',  'security_admin', 'privileged', FALSE, 1),
('analyst.taylor', 'analyst.taylor@secops.local', 'Sarah Taylor',      'Security Operations',  'soc_analyst',    'elevated',   FALSE, 1),
('analyst.chen',   'analyst.chen@secops.local',   'Michael Chen',      'Security Operations',  'soc_analyst',    'elevated',   FALSE, 1),
('dev.patel',      'dev.patel@corp.local',        'Priya Patel',       'Software Development', 'developer',      'standard',   FALSE, 3),
('dev.kim',        'dev.kim@corp.local',          'Jin Kim',           'Software Development', 'developer',      'standard',   FALSE, 3),
('hr.williams',    'hr.williams@corp.local',      'Diana Williams',    'Human Resources',      'hr_manager',     'standard',   FALSE, 4),
('net.garcia',     'net.garcia@corp.local',       'Carlos Garcia',     'Network Engineering',  'net_engineer',   'elevated',   FALSE, 2),
('exec.thompson',  'exec.thompson@corp.local',    'Robert Thompson',   'Executive Leadership', 'ciso',           'privileged', FALSE, 5),
('svc.etl',        'svc.etl@system.local',        'ETL Service Account','Security Operations', 'service',        'elevated',   TRUE,  1),
('svc.monitoring', 'svc.monitor@system.local',    'Monitoring Service','Network Engineering',  'service',        'standard',   TRUE,  2);

-- ===================== DIM_DESTINATION =====================
INSERT INTO dim_destination (dest_ip, dest_hostname, dest_port, protocol, service_name, is_external, geo_country, geo_city, geo_id) VALUES
('10.0.3.100',    'srv-web-01',          443,   'HTTPS', 'https',    FALSE, 'United States', 'San Francisco', 2),
('10.0.3.101',    'srv-db-01',           5432,  'TCP',   'postgres', FALSE, 'United States', 'San Francisco', 2),
('10.0.3.102',    'srv-app-01',          8080,  'HTTP',  'http',     FALSE, 'United States', 'New York',      1),
('8.8.8.8',       'dns.google',          53,    'UDP',   'dns',      TRUE,  'United States', 'Mountain View', 2),
('185.220.101.1', 'tor-exit-node',       443,   'HTTPS', 'tor',      TRUE,  'Germany',       'Frankfurt',     4),
('45.33.32.156',  'scanme.nmap.org',     80,    'HTTP',  'http',     TRUE,  'United States', 'San Francisco', 2),
('103.224.182.1', 'malware-c2.example',  4444,  'TCP',   'c2',       TRUE,  'China',         'Beijing',       6),
('23.128.248.1',  'vpn-exit.example',    1194,  'UDP',   'openvpn',  TRUE,  'Russia',        'Moscow',        5),
('10.0.6.1',      'smtp-relay-01',       25,    'TCP',   'smtp',     FALSE, 'United States', 'New York',      1),
('10.0.7.1',      'dns-internal-01',     53,    'UDP',   'dns',      FALSE, 'United States', 'New York',      1);

-- ===================== DIM_THREAT =====================
INSERT INTO dim_threat (threat_name, threat_category, threat_subcategory, mitre_tactic_id, mitre_tactic_name, mitre_technique_id, mitre_technique, cve_id, risk_score, is_known_apt, technique_id) VALUES
('Brute Force SSH',             'Intrusion',   'Credential Attack',  'TA0006','Credential Access',  'T1110',    'Brute Force',                 NULL,           75, FALSE, 6),
('Phishing Email',              'Phishing',    'Email',              'TA0001','Initial Access',     'T1566.001','Spearphishing Attachment',     NULL,           80, FALSE, 2),
('Ransomware Deployment',       'Malware',     'Ransomware',         'TA0040','Impact',             'T1486',    'Data Encrypted for Impact',    NULL,           95, TRUE,  15),
('SQL Injection Attempt',       'Intrusion',   'Web Attack',         'TA0001','Initial Access',     'T1190',    'Exploit Public-Facing App',    'CVE-2024-1234',85, FALSE, 11),
('DDoS Attack',                 'DDoS',        'Volumetric',         'TA0040','Impact',             NULL,       NULL,                           NULL,           90, FALSE, NULL),
('Lateral Movement via RDP',    'Intrusion',   'Lateral Movement',   'TA0008','Lateral Movement',   'T1021',    'Remote Services',              NULL,           70, FALSE, 8),
('Malware C2 Communication',    'Malware',     'Command & Control',  'TA0011','Command and Control','T1071',    'Application Layer Protocol',   NULL,           85, TRUE,  9),
('Privilege Escalation',        'Intrusion',   'Privilege Abuse',    'TA0003','Persistence',        'T1078',    'Valid Accounts',               'CVE-2024-5678',80, FALSE, 5),
('Data Exfiltration',           'Exfiltration','Network Transfer',   'TA0010','Exfiltration',       'T1048',    'Exfil Over Alt Protocol',      NULL,           90, TRUE,  10),
('Port Scan Detected',          'Reconnaissance','Network Scan',     'TA0043','Reconnaissance',     NULL,       NULL,                           NULL,           40, FALSE, NULL),
('PowerShell Execution',        'Execution',   'Script Execution',   'TA0002','Execution',          'T1059.001','PowerShell',                   NULL,           60, FALSE, 4),
('Scheduled Task Created',      'Persistence', 'Persistence',        'TA0002','Execution',          'T1053',    'Scheduled Task/Job',           NULL,           55, FALSE, 12),
('Firewall Rule Disabled',      'Defense Evasion','Config Change',   'TA0005','Defense Evasion',    'T1562',    'Impair Defenses',              NULL,           75, FALSE, 14),
('Obfuscated File Download',    'Malware',     'File Based',         'TA0005','Defense Evasion',    'T1027',    'Obfuscated Files',             NULL,           70, FALSE, 13),
('Unauthorized VPN Access',     'Intrusion',   'Remote Access',      'TA0001','Initial Access',     'T1078',    'Valid Accounts',               NULL,           65, FALSE, 5);

-- ===================== DIM_TIME (generate 30 days of hourly records) =====================
INSERT INTO dim_time (full_timestamp, date_value, year, quarter, month, month_name, week_of_year, day_of_month, day_of_week, day_name, hour, minute, is_weekend, is_business_hour, shift)
SELECT
    ts,
    ts::DATE,
    EXTRACT(YEAR FROM ts)::INT,
    EXTRACT(QUARTER FROM ts)::INT,
    EXTRACT(MONTH FROM ts)::INT,
    TO_CHAR(ts, 'Month'),
    EXTRACT(WEEK FROM ts)::INT,
    EXTRACT(DAY FROM ts)::INT,
    EXTRACT(DOW FROM ts)::INT,
    TO_CHAR(ts, 'Day'),
    EXTRACT(HOUR FROM ts)::INT,
    0,
    EXTRACT(DOW FROM ts)::INT IN (0, 6),
    EXTRACT(HOUR FROM ts)::INT BETWEEN 9 AND 16,
    CASE
        WHEN EXTRACT(HOUR FROM ts)::INT BETWEEN 7 AND 14 THEN 'day'
        WHEN EXTRACT(HOUR FROM ts)::INT BETWEEN 15 AND 22 THEN 'evening'
        ELSE 'night'
    END
FROM generate_series(
    NOW() - INTERVAL '30 days',
    NOW(),
    INTERVAL '1 hour'
) AS ts;

-- ===================== FACT_SECURITY_EVENTS (1000 synthetic events) =====================
INSERT INTO fact_security_events (
    time_id, source_id, threat_id, severity_id, user_id, destination_id,
    event_timestamp, event_type, event_action, event_outcome,
    bytes_in, bytes_out, packet_count, duration_ms, attempt_count, risk_score,
    parsed_payload, etl_batch_id
)
SELECT
    -- Random dimension keys
    (SELECT time_id FROM dim_time ORDER BY RANDOM() LIMIT 1),
    (1 + FLOOR(RANDOM() * 10))::INT,    -- source_id 1-10
    (1 + FLOOR(RANDOM() * 15))::INT,    -- threat_id 1-15
    (1 + FLOOR(RANDOM() * 5))::INT,     -- severity_id 1-5
    (1 + FLOOR(RANDOM() * 10))::INT,    -- user_id 1-10
    (1 + FLOOR(RANDOM() * 10))::INT,    -- destination_id 1-10

    -- Timestamp within last 30 days
    NOW() - (RANDOM() * INTERVAL '30 days'),

    -- Event metadata
    (ARRAY['alert','incident','log','anomaly'])[1 + FLOOR(RANDOM()*4)::INT],
    (ARRAY['blocked','allowed','detected','quarantined'])[1 + FLOOR(RANDOM()*4)::INT],
    (ARRAY['success','failure','unknown'])[1 + FLOOR(RANDOM()*3)::INT],

    -- Measures
    (RANDOM() * 1000000)::BIGINT,    -- bytes_in
    (RANDOM() * 500000)::BIGINT,     -- bytes_out
    (RANDOM() * 10000)::INT,         -- packet_count
    (RANDOM() * 30000)::INT,         -- duration_ms
    (1 + RANDOM() * 20)::INT,        -- attempt_count
    (RANDOM() * 100)::DECIMAL(5,2),  -- risk_score

    -- Sample JSON payload
    jsonb_build_object(
        'source_port', (1024 + FLOOR(RANDOM()*64000))::INT,
        'dest_port', (ARRAY[22,80,443,3389,8080,53,25,4444])[1 + FLOOR(RANDOM()*8)::INT],
        'protocol', (ARRAY['TCP','UDP','ICMP','HTTP','HTTPS'])[1 + FLOOR(RANDOM()*5)::INT],
        'alert_signature', 'SIG-' || LPAD((FLOOR(RANDOM()*9999))::TEXT, 4, '0'),
        'geo_src_country', (ARRAY['US','CN','RU','DE','BR','IN','GB','IR','KP','JP'])[1 + FLOOR(RANDOM()*10)::INT]
    ),

    'SEED-BATCH-001'
FROM generate_series(1, 1000);

-- Verify counts
DO $$
BEGIN
    RAISE NOTICE 'Seed data loaded successfully!';
    RAISE NOTICE 'dim_severity: % rows',    (SELECT COUNT(*) FROM dim_severity);
    RAISE NOTICE 'dim_geo_location: % rows', (SELECT COUNT(*) FROM dim_geo_location);
    RAISE NOTICE 'dim_os_details: % rows',  (SELECT COUNT(*) FROM dim_os_details);
    RAISE NOTICE 'dim_vendor: % rows',      (SELECT COUNT(*) FROM dim_vendor);
    RAISE NOTICE 'dim_department: % rows',  (SELECT COUNT(*) FROM dim_department);
    RAISE NOTICE 'dim_source: % rows',      (SELECT COUNT(*) FROM dim_source);
    RAISE NOTICE 'dim_user: % rows',        (SELECT COUNT(*) FROM dim_user);
    RAISE NOTICE 'dim_threat: % rows',      (SELECT COUNT(*) FROM dim_threat);
    RAISE NOTICE 'dim_time: % rows',        (SELECT COUNT(*) FROM dim_time);
    RAISE NOTICE 'fact_security_events: % rows', (SELECT COUNT(*) FROM fact_security_events);
END $$;
