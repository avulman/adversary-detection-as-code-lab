from pathlib import Path
import datetime
import json
import os
import re
import sys
import uuid

import yaml

from detection_common import (
    ROOT,
    SO_SIGMA_DIR as SIGMA_DIR,
    SO_SURICATA_DIR as SURICATA_DIR,
    SPLUNK_DIR,
    fail,
    list_sigma_files,
    list_splunk_files,
    list_suricata_files,
    log,
    parse_splunk_detection,
    rel,
    warn,
)
from test_splunk_detections import SplunkSearchError, extract_base_search, parse_base_search

"""
Validates detection syntax.

- Sigma: YAML structure, required keys, a valid UUID id, level, status,
  date formats and lowercase namespaced tags
- Suricata: rule structure and required msg/sid/rev options
- Splunk: metadata, then the SPL is sent to the Splunk REST parser

The Splunk REST step needs SPLUNK_BASE_URL/USERNAME/PASSWORD. Run with
--offline (or SKIP_SPLUNK_REST=1) to skip only that step when no Splunk
instance is reachable; it is reported as [SKIP]. Default behaviour is
unchanged: missing credentials fail the run.
"""

# Splunk API creds for syntax validation
SPLUNK_BASE_URL = os.getenv("SPLUNK_BASE_URL", "").rstrip("/")
SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME", "")
SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD", "")

# skip the Splunk REST parser step (lab is offline)
OFFLINE = "--offline" in sys.argv[1:] or os.getenv("SKIP_SPLUNK_REST", "").strip().lower() in {"1", "true", "yes"}

# allowed Sigma values (Sigma rule specification)
SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
SIGMA_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
SIGMA_TAG_NAMESPACES = {"attack", "car", "cve", "d3fend", "detection", "stp", "tlp"}


# ensure a required directory exists and is valid
def ensure_exists(path: Path, description: str):
    if not path.exists():
        fail(f"Missing {description}: {path.relative_to(ROOT)}")
    if not path.is_dir():
        fail(f"Expected directory for {description}: {path.relative_to(ROOT)}")


# validate Sigma rules for structure and required fields
def validate_sigma_rules():
    ensure_exists(SIGMA_DIR, "Sigma detections directory")

    files = list_sigma_files()
    if not files:
        warn("No Sigma rules found")
        return

    required_top_level = {"title", "logsource", "detection"}

    for path in files:
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
        # ensure file is not empty
        if not raw:
            fail(f"Sigma rule is empty: {path.relative_to(ROOT)}")

        try:
            data = yaml.safe_load(raw)
        except Exception as e:
            fail(f"Invalid YAML in Sigma rule {path.relative_to(ROOT)}: {e}")

        # ensure yaml parsed into a dictionary
        if not isinstance(data, dict):
            fail(f"Sigma rule must be a YAML object: {path.relative_to(ROOT)}")

        # validate required top-level keys
        missing = sorted(required_top_level - set(data.keys()))
        if missing:
            fail(
                f"Sigma rule missing required keys in {path.relative_to(ROOT)}: "
                + ", ".join(missing)
            )

        # validate title field
        if not isinstance(data.get("title"), str) or not data["title"].strip():
            fail(f"Sigma rule title must be a non-empty string: {path.relative_to(ROOT)}")

        # validate logsource structure
        if not isinstance(data.get("logsource"), dict) or not data["logsource"]:
            fail(f"Sigma rule logsource must be a non-empty object: {path.relative_to(ROOT)}")

        # validate detection section
        if not isinstance(data.get("detection"), dict) or not data["detection"]:
            fail(f"Sigma rule detection must be a non-empty object: {path.relative_to(ROOT)}")

        # ensure detection condition exists
        if "condition" not in data["detection"]:
            fail(f"Sigma rule detection must include condition: {path.relative_to(ROOT)}")

        validate_sigma_metadata(path, data)

        log(f"Sigma syntax OK: {path.relative_to(ROOT)}")


# validate Sigma id, level, status, dates and tags against the Sigma specification
def validate_sigma_metadata(path: Path, data: dict):
    where = rel(path)

    # id must be a canonical UUID (pySigma rejects anything else)
    rule_id = data.get("id")
    try:
        if not isinstance(rule_id, str) or str(uuid.UUID(rule_id)) != rule_id.lower():
            raise ValueError
    except ValueError:
        fail(f"Sigma id must be a valid UUID in {where}: {rule_id!r}")

    if data.get("level") not in SIGMA_LEVELS:
        fail(f"Sigma level must be one of {sorted(SIGMA_LEVELS)} in {where}: {data.get('level')!r}")

    if data.get("status") not in SIGMA_STATUSES:
        fail(f"Sigma status must be one of {sorted(SIGMA_STATUSES)} in {where}: {data.get('status')!r}")

    # dates are YYYY-MM-DD (YAML may already parse them as dates)
    for key in ("date", "modified"):
        value = data.get(key)
        if value is None:
            continue
        if isinstance(value, datetime.date):
            continue
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            fail(f"Sigma {key} must be YYYY-MM-DD in {where}: {value!r}")

    # tags are lowercase namespace.value strings, with at least one ATT&CK technique
    tags = data.get("tags")
    if not isinstance(tags, list) or not tags:
        fail(f"Sigma rule must have a non-empty tags list in {where}")
    for tag in tags:
        if not isinstance(tag, str) or tag != tag.lower() or not re.fullmatch(r"[a-z0-9]+\.[a-z0-9._\-]+", tag):
            fail(f"Sigma tag must be lowercase 'namespace.value' in {where}: {tag!r}")
        if tag.split(".", 1)[0] not in SIGMA_TAG_NAMESPACES:
            fail(f"Sigma tag uses an unknown namespace in {where}: {tag!r}")
    if not any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag) for tag in tags):
        fail(f"Sigma rule needs an attack.tXXXX technique tag in {where}")


# parse Suricata rule options into key-value pairs
# e.g.: msg:"test"; sid:1001; > {"msg": "test", "sid": "1001"}
def parse_suricata_options(options_text: str) -> dict[str, str]:
    parsed = {}
    # split by semicolon and strip whitespace
    parts = [part.strip() for part in options_text.split(";") if part.strip()]

    for part in parts:
        if ":" in part:
            key, value = part.split(":", 1)
            parsed[key.strip().lower()] = value.strip()
        else:
            parsed[part.strip().lower()] = ""

    return parsed


# validate Suricata rules for syntax and required fields
def validate_suricata_rules():
    ensure_exists(SURICATA_DIR, "Suricata detections directory")

    files = list_suricata_files()
    if not files:
        warn("No Suricata rules found")
        return

    # regex pattern for full Suricata rule structure
    rule_pattern = re.compile(
        r"^(alert|drop|reject|pass)\s+"      # action
        r"(\S+)\s+"                          # proto
        r"(\S+)\s+"                          # src addr
        r"(\S+)\s+"                          # src port
        r"(->|<>)\s+"                        # direction
        r"(\S+)\s+"                          # dst addr
        r"(\S+)\s*"                          # dst port
        r"\((.*)\)\s*$",                     # options
        re.IGNORECASE | re.DOTALL,
    )

    for path in files:
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
        # ensure rule is not empty
        if not raw:
            fail(f"Suricata rule is empty: {path.relative_to(ROOT)}")
        
        # basic sanity check for balanced parentheses
        if raw.count("(") != raw.count(")"):
            fail(f"Unbalanced parentheses in Suricata rule: {path.relative_to(ROOT)}")

        match = rule_pattern.match(raw)
        if not match:
            fail(f"Invalid Suricata rule structure: {path.relative_to(ROOT)}")

        options_text = match.group(8).strip()
        # ensure options block exists
        if not options_text:
            fail(f"Suricata rule missing options block: {path.relative_to(ROOT)}")
        # parse options into dictionary
        options = parse_suricata_options(options_text)

        # validate required fields
        for required_key in ("msg", "sid", "rev"):
            if required_key not in options or not options[required_key]:
                fail(
                    f"Suricata rule missing required option '{required_key}': "
                    f"{path.relative_to(ROOT)}"
                )

        # ensure SID and rev are numeric
        if not re.fullmatch(r"\d+", options["sid"]):
            fail(f"Suricata sid must be numeric: {path.relative_to(ROOT)}")

        if not re.fullmatch(r"\d+", options["rev"]):
            fail(f"Suricata rev must be numeric: {path.relative_to(ROOT)}")

        log(f"Suricata syntax OK: {path.relative_to(ROOT)}")


# validate Splunk query syntax using Splunk REST API parser
def splunk_parse_search(query: str, path: Path):
    import requests

    # disable SSL warnings for lab
    requests.packages.urllib3.disable_warnings()

    if not SPLUNK_BASE_URL or not SPLUNK_USERNAME or not SPLUNK_PASSWORD:
        fail(
            "Missing SPLUNK_BASE_URL, SPLUNK_USERNAME, or SPLUNK_PASSWORD "
            "for Splunk SPL syntax validation"
        )

    normalized_query = query.strip()
    if not normalized_query.lower().startswith(("search ", "|", "from ")):
        normalized_query = f"search {normalized_query}"

    # ensure query starts with valid SPL command
    url = f"{SPLUNK_BASE_URL}/services/search/parser"

    # send query to Splunk parser endpoint
    response = requests.post(
        url,
        auth=(SPLUNK_USERNAME, SPLUNK_PASSWORD),
        verify=False,
        data={
            "q": normalized_query,
            "output_mode": "json",
        },
        timeout=30,
    )

    # fail if HTTP request fails
    if response.status_code != 200:
        fail(
            f"Splunk parser rejected {path.relative_to(ROOT)} "
            f"(HTTP {response.status_code}): {response.text[:500]}"
        )

    try:
        payload = response.json()
    except json.JSONDecodeError:
        fail(
            f"Splunk parser returned non-JSON response for {path.relative_to(ROOT)}: "
            f"{response.text[:500]}"
        )

    # check for parser error messages
    if isinstance(payload, dict) and payload.get("messages"):
        error_messages = []
        for message in payload["messages"]:
            if str(message.get("type", "")).upper() == "ERROR":
                error_messages.append(message.get("text", "Unknown parser error"))

        if error_messages:
            fail(
                f"Splunk parser reported error(s) for {path.relative_to(ROOT)}: "
                + " | ".join(error_messages)
            )


# validate Splunk rules using metadata + parser validation
def validate_splunk_rules():
    ensure_exists(SPLUNK_DIR, "Splunk detections directory")

    files = list_splunk_files()
    if not files:
        warn("No Splunk rules found")
        return

    for path in files:
        metadata, query = parse_splunk_detection(path)

        # validate MITRE format
        if not metadata["mitre"].upper().startswith("T"):
            fail(f"Invalid MITRE value in {path.relative_to(ROOT)}: {metadata['mitre']}")

        # validate SPL syntax via Splunk API, unless running offline
        if OFFLINE:
            # still parse the base search with the local evaluator's parser
            try:
                parse_base_search(extract_base_search(query))
            except SplunkSearchError as e:
                fail(f"Local base-search parse failed for {path.relative_to(ROOT)}: {e}")
            print(
                f"[SKIP] Splunk REST parser validation skipped for {path.relative_to(ROOT)} "
                "(--offline / SKIP_SPLUNK_REST=1); metadata and local base-search parse checked only"
            )
            continue
        splunk_parse_search(query, path)
        log(f"Splunk syntax OK: {path.relative_to(ROOT)}")


def main():
    validate_sigma_rules()
    validate_suricata_rules()
    validate_splunk_rules()
    print("[PASS] Detection syntax validation succeeded")


if __name__ == "__main__":
    main()