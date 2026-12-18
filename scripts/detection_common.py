"""
Shared helpers for the detection-as-code scripts.

- Repository paths and logging helpers
- Splunk `# key: value` metadata parser
- Security Onion state file loader and repo-vs-state diff
- Technique / SID extraction helpers
- Test fixture manifest validation

Only the standard library is used here, so every workflow can import it
without installing extra packages.

Functions that take an optional `problems` list append error messages to it
when it is given (collect-all mode) and stop the script with [FAIL] when it
is not (fail-fast mode).
"""

from pathlib import Path
import json
import re
import sys

# root directory relative to this file
ROOT = Path(__file__).resolve().parent.parent

# detection directories
DETECTIONS_DIR = ROOT / "detections"
SPLUNK_DIR = DETECTIONS_DIR / "splunk" / "mitre-att&ck"
SO_BASE_DIR = DETECTIONS_DIR / "security-onion"
SO_SURICATA_DIR = SO_BASE_DIR / "suricata"
SO_SIGMA_DIR = SO_BASE_DIR / "sigma"

# test fixture directories
TESTS_DIR = ROOT / "tests"
SPLUNK_TESTS_DIR = TESTS_DIR / "splunk"
SIGMA_TESTS_DIR = TESTS_DIR / "sigma"
SURICATA_TESTS_DIR = TESTS_DIR / "suricata"

# validation scenarios and matrix
VALIDATIONS_DIR = ROOT / "validations"
SCENARIOS_DIR = VALIDATIONS_DIR / "scenarios"
SCENARIO_TEMPLATE_NAME = "_scenarios_template.md"
MATRIX_FILE = VALIDATIONS_DIR / "detection-validation-matrix.md"

# Security Onion state file (record of what was last deployed)
STATE_DIR = ROOT / "state"
STATE_FILE = STATE_DIR / "securityonion_rule_state.json"

# Security Onion engines tracked in the state file
ALLOWED_STATE_ENGINES = {"suricata", "sigma"}

# metadata keys every Splunk detection must define
SPLUNK_REQUIRED_METADATA = [
    "name",
    "mitre",
    "description",
    "app",
    "cron_schedule",
    "disabled",
    "email_subject",
    "email_message",
]

# fixture manifest values
FIXTURE_KINDS = ("positive", "negative")
FIXTURE_ORIGINS = {"captured", "synthetic"}
PCAP_STATUSES = {"withheld", "included"}
PCAP_SUFFIXES = {".pcap", ".pcapng"}


# print a failure and exit non-zero
def fail(msg: str):
    print(f"[FAIL] {msg}")
    sys.exit(1)


# print an informational message
def log(msg: str):
    print(f"[INFO] {msg}")


# print a non-fatal warning
def warn(msg: str):
    print(f"[WARN] {msg}")


# report a problem: collect it if a list is given, otherwise fail immediately
def report(problems: list | None, msg: str):
    if problems is None:
        fail(msg)
    problems.append(msg)


# path relative to the repo root for readable messages
def rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


# normalize rule content by collapsing all whitespace
def normalize_rule_content(content: str) -> str:
    return " ".join(content.split())


# --- detection file listing ---

def list_splunk_files() -> list[Path]:
    if not SPLUNK_DIR.is_dir():
        return []
    return sorted(SPLUNK_DIR.glob("*.spl"))


def list_suricata_files() -> list[Path]:
    if not SO_SURICATA_DIR.is_dir():
        return []
    return sorted(SO_SURICATA_DIR.glob("*.rules"))


# Sigma rules are collected recursively to support nested folders
def list_sigma_files() -> list[Path]:
    if not SO_SIGMA_DIR.is_dir():
        return []
    return sorted(list(SO_SIGMA_DIR.rglob("*.yml")) + list(SO_SIGMA_DIR.rglob("*.yaml")))


# --- Splunk metadata ---

# parse a Splunk detection file into metadata (from `# key: value` lines) and query
def parse_splunk_detection(path: Path, problems: list | None = None) -> tuple[dict, str]:
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    metadata = {}
    query_lines = []

    for line in lines:
        if line.startswith("# ") and ":" in line:
            key, value = line[2:].split(":", 1)
            metadata[key.strip().lower()] = value.strip()
        else:
            query_lines.append(line)

    query = "\n".join(query_lines).strip()

    # ensure required metadata is present
    missing = [k for k in SPLUNK_REQUIRED_METADATA if k not in metadata]
    if missing:
        report(problems, f"{rel(path)} missing metadata keys: {', '.join(missing)}")

    # ensure query is not empty
    if not query:
        report(problems, f"{rel(path)} has an empty search query")

    return metadata, query


# --- technique and SID helpers ---

# extract technique id from filename (e.g.: t1046_nmap > T1046)
def technique_from_stem(stem: str) -> str | None:
    match = re.match(r"^(t\d{4}(?:\.\d{3})?)(?![\d.])", stem, re.IGNORECASE)
    return match.group(1).upper() if match else None


# extract every ATT&CK technique tag from Sigma rule text (attack.t1021.001 > T1021.001)
# plain text parsing so callers do not need PyYAML
def sigma_techniques_from_tags(text: str) -> list[str]:
    found = re.findall(r"(?im)^\s*-\s*['\"]?attack\.(t\d{4}(?:\.\d{3})?)['\"]?\s*$", text)
    return sorted({t.upper() for t in found})


# extract sid value from Suricata rule content
def extract_sid(content: str) -> str | None:
    match = re.search(r"\bsid\s*:\s*(\d+)\b", content, re.IGNORECASE)
    return match.group(1) if match else None


# --- Security Onion state ---

# load and validate the state file that records deployed Security Onion rules
def load_state(problems: list | None = None) -> dict:
    empty = {engine: {} for engine in ALLOWED_STATE_ENGINES}

    if not STATE_FILE.exists():
        return empty

    if not STATE_FILE.is_file():
        report(problems, f"{rel(STATE_FILE)} exists but is not a file. It must be a JSON file.")
        return empty

    try:
        raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        report(problems, f"State file is not valid JSON: {e}")
        return empty
    except Exception as e:
        report(problems, f"Unable to read state file: {e}")
        return empty

    # ensure top-level structure is a dictionary
    if not isinstance(raw, dict):
        report(problems, "State file must contain a top-level JSON object")
        return empty

    # allow legacy zeek state to exist and drop it
    raw.pop("zeek", None)

    for engine in ALLOWED_STATE_ENGINES:
        raw.setdefault(engine, {})

    # validate no unsupported keys exist
    extra_keys = set(raw.keys()) - ALLOWED_STATE_ENGINES
    if extra_keys:
        report(problems, "State file contains unsupported top-level keys: " + ", ".join(sorted(extra_keys)))
        for key in extra_keys:
            raw.pop(key, None)

    # validate structure of each engine section
    for engine in sorted(ALLOWED_STATE_ENGINES):
        entries = raw[engine]
        if not isinstance(entries, dict):
            report(problems, f"State section '{engine}' must be an object")
            raw[engine] = {}
            continue
        for name, content in list(entries.items()):
            if not isinstance(name, str) or not name.strip():
                report(problems, f"Invalid rule name found in state section '{engine}'")
                entries.pop(name, None)
            elif not isinstance(content, str) or not content.strip():
                report(problems, f"State entry '{engine}:{name}' must contain a non-empty rule string")
                entries.pop(name, None)

    return raw


# collect all Security Onion rules from the repo (the desired state)
# keys are file names (Sigma keeps its relative path), values are stripped content
def collect_security_onion_repo_rules(problems: list | None = None) -> dict:
    repo_state = {"suricata": {}, "sigma": {}}

    if SO_SURICATA_DIR.exists() and not SO_SURICATA_DIR.is_dir():
        report(problems, "detections/security-onion/suricata must be a directory")
    for path in list_suricata_files():
        content = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not content:
            report(problems, f"{rel(path)} is empty")
            continue
        repo_state["suricata"][path.name] = content

    if SO_SIGMA_DIR.exists() and not SO_SIGMA_DIR.is_dir():
        report(problems, "detections/security-onion/sigma must be a directory")
    for path in list_sigma_files():
        content = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not content:
            report(problems, f"{rel(path)} is empty")
            continue
        # use relative path to preserve folder structure for uniqueness
        repo_state["sigma"][path.relative_to(SO_SIGMA_DIR).as_posix()] = content

    return repo_state


# compare repo rules vs saved state to determine create/delete/update operations
# whitespace-only differences are ignored; content is returned as given
def diff_security_onion_rules(repo_state: dict, saved_state: dict) -> list[dict]:
    changes = []

    for engine in sorted(ALLOWED_STATE_ENGINES):
        repo_rules = repo_state.get(engine, {})
        state_rules = saved_state.get(engine, {})
        repo_names = set(repo_rules.keys())
        state_names = set(state_rules.keys())

        # new rules in repo > create
        for name in sorted(repo_names - state_names):
            changes.append({
                "engine": engine,
                "action": "create",
                "name": name,
                "new_content": repo_rules[name],
                "old_content": None,
            })

        # rules removed from repo > delete
        for name in sorted(state_names - repo_names):
            changes.append({
                "engine": engine,
                "action": "delete",
                "name": name,
                "new_content": None,
                "old_content": state_rules[name],
            })

        # rules present in both > update if content differs
        for name in sorted(repo_names & state_names):
            if normalize_rule_content(repo_rules[name]) != normalize_rule_content(state_rules[name]):
                changes.append({
                    "engine": engine,
                    "action": "update",
                    "name": name,
                    "new_content": repo_rules[name],
                    "old_content": state_rules[name],
                })

    return changes


# one-line description of a change for logs
def format_change(change: dict) -> str:
    return f"{change['engine']}:{change['action']}:{change['name']}"


# --- test configs and fixture manifests ---

# load a test_config.json file
def load_test_config(config_path: Path, problems: list | None = None) -> dict | None:
    if not config_path.is_file():
        report(problems, f"Missing test config: {rel(config_path)}")
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception as e:
        report(problems, f"Invalid JSON in {rel(config_path)}: {e}")
        return None
    if not isinstance(data, dict):
        report(problems, f"{rel(config_path)} must contain a JSON object")
        return None
    return data


# files under a test dir other than test_config.json, as posix paths relative to the dir
def _files_on_disk(test_dir: Path) -> set[str]:
    return {
        p.relative_to(test_dir).as_posix()
        for p in test_dir.rglob("*")
        if p.is_file() and p.name != "test_config.json"
    }


# validate a "<kind>/<file>" manifest key; returns the kind or None
def _manifest_kind(key: str) -> str | None:
    parts = key.split("/")
    if len(parts) != 2 or parts[0] not in FIXTURE_KINDS or not parts[1]:
        return None
    return parts[0]


# validate the "fixtures" manifest of a Splunk/Sigma test_config.json
# returns sorted fixture entries: {"key", "path", "kind", "origin", ...}
def validate_fixture_manifest(test_dir: Path, config: dict, problems: list) -> list[dict]:
    where = rel(test_dir / "test_config.json")
    manifest = config.get("fixtures")
    if not isinstance(manifest, dict) or not manifest:
        problems.append(f"{where} must contain a non-empty 'fixtures' object declaring every fixture file")
        return []

    entries = []
    for key in sorted(manifest):
        meta = manifest[key]
        kind = _manifest_kind(key)
        if kind is None or not key.endswith(".json"):
            problems.append(f"{where}: fixture key '{key}' must look like 'positive/<name>.json' or 'negative/<name>.json'")
            continue
        if not isinstance(meta, dict):
            problems.append(f"{where}: fixture '{key}' must map to an object")
            continue

        path = test_dir / key
        if not path.is_file():
            problems.append(f"{where}: declared fixture '{key}' does not exist")

        origin = meta.get("origin")
        if origin not in FIXTURE_ORIGINS:
            problems.append(f"{where}: fixture '{key}' origin must be one of {sorted(FIXTURE_ORIGINS)}, got {origin!r}")

        description = meta.get("description")
        if not isinstance(description, str) or not description.strip():
            problems.append(f"{where}: fixture '{key}' needs a non-empty description")

        # captured telemetry must say whether it was edited after capture
        if origin == "captured":
            modified = meta.get("modified")
            if not isinstance(modified, bool):
                problems.append(f"{where}: captured fixture '{key}' needs a boolean 'modified'")
            elif modified:
                note = meta.get("modification_note")
                if not isinstance(note, str) or not note.strip():
                    problems.append(f"{where}: fixture '{key}' is modified but has no 'modification_note'")

        derived_from = meta.get("derived_from")
        if derived_from is not None and (not isinstance(derived_from, str) or not derived_from.strip()):
            problems.append(f"{where}: fixture '{key}' derived_from must be a non-empty string when set")

        entries.append({"key": key, "path": path, "kind": kind, **meta})

    # nothing may exist on disk without being declared
    for key in sorted(_files_on_disk(test_dir) - set(manifest)):
        problems.append(f"{where}: file '{key}' exists but is not declared in 'fixtures'")

    # every rule needs both sides of the test
    for kind in FIXTURE_KINDS:
        if not any(e["kind"] == kind for e in entries):
            problems.append(f"{where}: at least one {kind} fixture is required")

    return entries


# validate the "pcaps" manifest of a Suricata test_config.json
# returns sorted entries: {"key", "path", "kind", "present", ...}
def validate_pcap_manifest(test_dir: Path, config: dict, problems: list) -> list[dict]:
    where = rel(test_dir / "test_config.json")
    manifest = config.get("pcaps")
    if not isinstance(manifest, dict) or not manifest:
        problems.append(f"{where} must contain a non-empty 'pcaps' object declaring every PCAP")
        return []

    entries = []
    for key in sorted(manifest):
        meta = manifest[key]
        kind = _manifest_kind(key)
        if kind is None or Path(key).suffix.lower() not in PCAP_SUFFIXES:
            problems.append(f"{where}: pcap key '{key}' must look like 'positive/<name>.pcap' or 'negative/<name>.pcap'")
            continue
        if not isinstance(meta, dict):
            problems.append(f"{where}: pcap '{key}' must map to an object")
            continue

        if meta.get("origin") not in FIXTURE_ORIGINS:
            problems.append(f"{where}: pcap '{key}' origin must be one of {sorted(FIXTURE_ORIGINS)}")
        description = meta.get("description")
        if not isinstance(description, str) or not description.strip():
            problems.append(f"{where}: pcap '{key}' needs a non-empty description")

        status = meta.get("status")
        path = test_dir / key
        present = path.is_file()
        if status not in PCAP_STATUSES:
            problems.append(f"{where}: pcap '{key}' status must be one of {sorted(PCAP_STATUSES)}")
        elif status == "included" and not present:
            problems.append(f"{where}: pcap '{key}' is marked included but is not on disk")

        entries.append({"key": key, "path": path, "kind": kind, "present": present, **meta})

    # PCAPs on disk must be declared
    for key in sorted(_files_on_disk(test_dir) - set(manifest)):
        if Path(key).suffix.lower() in PCAP_SUFFIXES:
            problems.append(f"{where}: pcap '{key}' exists but is not declared in 'pcaps'")

    if not any(e["kind"] == "positive" for e in entries):
        problems.append(f"{where}: at least one positive pcap must be declared")

    return entries
