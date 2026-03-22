"""
ETL Extract Layer — Multi-format log parsers.

Supports:
  - Syslog (RFC 3164 / RFC 5424)
  - JSON structured logs
  - CSV log exports
  - Windows Event Log XML
"""

import csv
import io
import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Generator

logger = logging.getLogger(__name__)

# ── Syslog RFC 3164 pattern ──────────────────────────────────────
SYSLOG_PATTERN = re.compile(
    r"^(?P<priority><\d+>)?"
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<app_name>\S+?)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.+)$"
)

# ── Syslog RFC 5424 pattern ──────────────────────────────────────
SYSLOG_5424_PATTERN = re.compile(
    r"^<(?P<priority>\d+)>"
    r"(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<app_name>\S+)\s+"
    r"(?P<proc_id>\S+)\s+"
    r"(?P<msg_id>\S+)\s+"
    r"(?P<structured_data>\[.*?\]|-)\s*"
    r"(?P<message>.*)$"
)


def parse_syslog_line(line: str) -> dict | None:
    """Parse a single syslog line (RFC 3164 or 5424)."""
    line = line.strip()
    if not line:
        return None

    # Try RFC 5424 first
    match = SYSLOG_5424_PATTERN.match(line)
    if match:
        data = match.groupdict()
        data["format"] = "syslog_5424"
        data["raw_log"] = line
        return data

    # Fall back to RFC 3164
    match = SYSLOG_PATTERN.match(line)
    if match:
        data = match.groupdict()
        data["format"] = "syslog_3164"
        data["raw_log"] = line
        return data

    logger.warning("Unparseable syslog line: %s", line[:100])
    return {"format": "syslog_unknown", "raw_log": line, "message": line}


def extract_syslog(filepath: Path) -> Generator[dict, None, None]:
    """Extract events from a syslog file."""
    logger.info("Extracting syslog: %s", filepath)
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line_num, line in enumerate(f, 1):
            parsed = parse_syslog_line(line)
            if parsed:
                parsed["line_number"] = line_num
                parsed["source_file"] = str(filepath)
                yield parsed


def extract_json(filepath: Path) -> Generator[dict, None, None]:
    """
    Extract events from JSON files.
    Supports both JSON-lines (one object per line) and JSON arrays.
    """
    logger.info("Extracting JSON: %s", filepath)
    content = filepath.read_text(encoding="utf-8", errors="replace")

    # Try JSON lines first
    if content.strip().startswith("{"):
        for line_num, line in enumerate(content.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                obj["format"] = "json"
                obj["line_number"] = line_num
                obj["source_file"] = str(filepath)
                obj["raw_log"] = line
                yield obj
            except json.JSONDecodeError as e:
                logger.warning("JSON parse error at line %d: %s", line_num, e)
    else:
        # Try as a JSON array
        try:
            records = json.loads(content)
            if isinstance(records, list):
                for idx, obj in enumerate(records):
                    obj["format"] = "json"
                    obj["line_number"] = idx + 1
                    obj["source_file"] = str(filepath)
                    obj["raw_log"] = json.dumps(obj)
                    yield obj
        except json.JSONDecodeError as e:
            logger.error("Failed to parse JSON file %s: %s", filepath, e)


def extract_csv(filepath: Path) -> Generator[dict, None, None]:
    """Extract events from CSV log exports."""
    logger.info("Extracting CSV: %s", filepath)
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for line_num, row in enumerate(reader, 2):  # header is line 1
            row["format"] = "csv"
            row["line_number"] = line_num
            row["source_file"] = str(filepath)
            row["raw_log"] = ",".join(row.values())
            yield row


def extract_windows_event_xml(filepath: Path) -> Generator[dict, None, None]:
    """Extract events from Windows Event Log XML exports."""
    logger.info("Extracting Windows Event XML: %s", filepath)
    import xml.etree.ElementTree as ET

    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

        for idx, event in enumerate(root.findall(".//e:Event", ns), 1):
            system = event.find("e:System", ns)
            event_data = event.find("e:EventData", ns)

            record = {
                "format": "windows_event_xml",
                "event_id_windows": system.findtext("e:EventID", "", ns),
                "level": system.findtext("e:Level", "", ns),
                "provider": system.find("e:Provider", ns).get("Name", "") if system.find("e:Provider", ns) is not None else "",
                "computer": system.findtext("e:Computer", "", ns),
                "timestamp": system.findtext("e:TimeCreated", "", ns),
                "channel": system.findtext("e:Channel", "", ns),
                "line_number": idx,
                "source_file": str(filepath),
                "raw_log": ET.tostring(event, encoding="unicode"),
            }

            # Extract event data fields
            if event_data is not None:
                for data in event_data.findall("e:Data", ns):
                    name = data.get("Name", f"field_{idx}")
                    record[f"data_{name}"] = data.text or ""

            yield record
    except ET.ParseError as e:
        logger.error("XML parse error in %s: %s", filepath, e)


# ── Dispatcher ────────────────────────────────────────────────────

EXTRACTORS = {
    ".log": extract_syslog,
    ".syslog": extract_syslog,
    ".json": extract_json,
    ".jsonl": extract_json,
    ".csv": extract_csv,
    ".xml": extract_windows_event_xml,
}


def extract_file(filepath: Path) -> Generator[dict, None, None]:
    """Auto-detect format and extract events from a file."""
    ext = filepath.suffix.lower()
    extractor = EXTRACTORS.get(ext)
    if extractor is None:
        logger.warning("Unsupported file extension: %s", ext)
        return
    yield from extractor(filepath)


def extract_directory(dirpath: Path) -> Generator[dict, None, None]:
    """Extract events from all supported files in a directory."""
    if not dirpath.is_dir():
        logger.error("Not a directory: %s", dirpath)
        return

    for ext in EXTRACTORS:
        for filepath in sorted(dirpath.glob(f"*{ext}")):
            logger.info("Processing: %s", filepath.name)
            yield from extract_file(filepath)
