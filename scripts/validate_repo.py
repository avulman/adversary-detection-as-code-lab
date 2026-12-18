import re

from detection_common import (
    MATRIX_FILE,
    SCENARIO_TEMPLATE_NAME,
    SCENARIOS_DIR,
    SO_SIGMA_DIR,
    SO_SURICATA_DIR,
    SPLUNK_DIR,
    STATE_DIR,
    STATE_FILE,
    VALIDATIONS_DIR,
    collect_security_onion_repo_rules,
    diff_security_onion_rules,
    extract_sid,
    fail,
    format_change,
    list_sigma_files,
    list_splunk_files,
    list_suricata_files,
    load_state,
    log,
    parse_splunk_detection,
    rel,
    sigma_techniques_from_tags,
    technique_from_stem,
    warn,
)

"""
Validates repository structure and detection standards.

- Ensures required directories and files exist
- Validates Splunk metadata, Sigma tags and Suricata SIDs against the
  technique in each detection's filename
- Checks detections, validation scenarios and the coverage matrix in both
  directions (no missing docs, no docs for detections that do not exist)
- Validates the Security Onion state file (the record of what was last
  deployed). The one-change-per-run limit is enforced by
  deploy_to_securityonion.py before it touches Security Onion, not here.

Every problem is collected and printed before exiting non-zero.
"""

# expected coverage matrix columns, in order
MATRIX_COLUMNS = [
    "Rule File",
    "Technique",
    "Tactic",
    "Detection",
    "Data Source",
    "Platform",
    "Alert Logic",
    "Score",
    "Coverage Area",
    "Gaps / Notes",
]

# detection file names referenced in backticks inside scenario docs
DETECTION_FILE_REF = re.compile(r"`(t\d{4}(?:\.\d{3})?_[A-Za-z0-9_.\-]+\.(?:spl|rules|ya?ml))`", re.IGNORECASE)


# ensure all required directories and files exist in the repo
def validate_required_paths(problems: list):
    for path in [SPLUNK_DIR, SO_SURICATA_DIR, SO_SIGMA_DIR, VALIDATIONS_DIR, SCENARIOS_DIR, STATE_DIR]:
        if not path.is_dir():
            problems.append(f"Required directory missing: {rel(path)}")

    for path in [MATRIX_FILE, STATE_FILE]:
        if not path.is_file():
            problems.append(f"Required file missing: {rel(path)}")


# collect every detection across Splunk, Suricata and Sigma
# the technique always comes from the filename, the naming standard of the repo
def collect_detections(problems: list) -> list[dict]:
    detections = []
    sources = [
        ("splunk", list_splunk_files()),
        ("suricata", list_suricata_files()),
        ("sigma", list_sigma_files()),
    ]

    for engine, paths in sources:
        for path in paths:
            technique = technique_from_stem(path.stem)
            if not technique:
                problems.append(f"Could not derive MITRE technique from filename: {rel(path)}")
            detections.append({
                "engine": engine,
                "path": path,
                "stem": path.stem,
                "filename": path.name,
                "technique": technique,
            })

    if not detections:
        problems.append("No detection files found across Splunk, Suricata, or Sigma")

    # stems key the scenario docs and matrix rows, so they must be unique
    seen = {}
    for d in detections:
        seen.setdefault(d["stem"], []).append(rel(d["path"]))
    for stem, paths in sorted(seen.items()):
        if len(paths) > 1:
            problems.append(f"Detection stem '{stem}' is used by more than one file: {', '.join(paths)}")

    return detections


# validate Splunk metadata and that the mitre key matches the filename
def validate_splunk_detections(detections: list[dict], problems: list):
    splunk = [d for d in detections if d["engine"] == "splunk"]
    if not splunk:
        problems.append(f"No .spl files found in {rel(SPLUNK_DIR)}")

    for d in splunk:
        metadata, query = parse_splunk_detection(d["path"], problems)
        mitre = metadata.get("mitre", "").strip().upper()

        if "mitre" in metadata and mitre != d["technique"]:
            problems.append(
                f"{rel(d['path'])}: metadata mitre '{metadata['mitre']}' does not match "
                f"filename technique '{d['technique']}'"
            )

        # warn if query does not explicitly reference an index
        if query and "index=" not in query.lower():
            warn(f"{d['filename']} may not explicitly reference an index")


# validate that Sigma ATT&CK technique tags match the filename
def validate_sigma_tags(detections: list[dict], problems: list):
    for d in detections:
        if d["engine"] != "sigma":
            continue
        tags = sigma_techniques_from_tags(d["path"].read_text(encoding="utf-8", errors="ignore"))
        if not tags:
            problems.append(f"{rel(d['path'])}: no attack.tXXXX technique tag found")
        elif tags != [d["technique"]]:
            problems.append(
                f"{rel(d['path'])}: technique tags {tags} do not match "
                f"filename technique '{d['technique']}'"
            )


# ensure Suricata SIDs exist, are unique, and do not reuse a SID that the
# state file records for a different rule (retired SIDs are never reused)
def validate_suricata_sids(saved_state: dict, problems: list):
    sid_to_names = {}
    for path in list_suricata_files():
        sid = extract_sid(path.read_text(encoding="utf-8", errors="ignore"))
        if not sid:
            problems.append(f"Suricata rule missing sid: {rel(path)}")
            continue
        sid_to_names.setdefault(sid, []).append(path.name)

    for sid, names in sorted(sid_to_names.items()):
        if len(names) > 1:
            problems.append(f"Duplicate Suricata SID in repo: sid:{sid} -> {', '.join(names)}")

    for state_name, content in sorted(saved_state.get("suricata", {}).items()):
        sid = extract_sid(content)
        for repo_name in sid_to_names.get(sid, []):
            if repo_name != state_name:
                problems.append(
                    f"sid:{sid} in {repo_name} is already recorded in the state file for "
                    f"{state_name}; give the rule a new SID"
                )


# return the body of a "## <heading>" section, or None if missing
def markdown_section(text: str, heading: str) -> str | None:
    match = re.search(rf"(?ims)^##\s+{re.escape(heading)}\s*$(.*?)(?=^##\s|\Z)", text)
    return match.group(1).strip() if match else None


# validate scenario docs against detections, in both directions
def validate_scenarios(detections: list[dict], problems: list):
    existing_files = {d["filename"] for d in detections}
    by_stem = {d["stem"]: d for d in detections}

    scenario_paths = sorted(p for p in SCENARIOS_DIR.glob("*.md") if p.name != SCENARIO_TEMPLATE_NAME)
    scenario_stems = {p.stem for p in scenario_paths}

    # every detection needs exactly one scenario
    for d in detections:
        if d["stem"] not in scenario_stems:
            problems.append(f"{rel(d['path'])} has no validation scenario: {rel(SCENARIOS_DIR / (d['stem'] + '.md'))}")

    for path in scenario_paths:
        detection = by_stem.get(path.stem)
        # every scenario must belong to a detection that exists
        if detection is None:
            problems.append(f"{rel(path)} does not match any detection file")
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")

        # the scenario must name its detection file exactly
        if f"`{detection['filename']}`" not in text:
            problems.append(f"{rel(path)} must reference its detection file as `{detection['filename']}`")

        # any detection file it names must exist
        for ref in sorted(set(DETECTION_FILE_REF.findall(text))):
            if ref not in existing_files:
                problems.append(f"{rel(path)} references `{ref}`, which is not a detection file in the repo")

        # the result must say more than a bare Pass/Fail
        result = markdown_section(text, "Result")
        if result is None:
            problems.append(f"{rel(path)} has no '## Result' section")
        elif result.strip().lower().rstrip(".") in {"pass", "fail", "passed", "failed"}:
            problems.append(f"{rel(path)} '## Result' is a bare '{result.strip()}'; record when, how and with what evidence")


# split a markdown table row into cells (escaped \| stays inside a cell)
def split_table_row(line: str) -> list[str]:
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\|"):
        inner = inner[:-1]
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", inner)]


# find every markdown table in the text as a list of row lists
def find_markdown_tables(text: str) -> list[list[tuple[int, list[str]]]]:
    tables = []
    current = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("|"):
            current.append((number, split_table_row(line)))
        elif current:
            tables.append(current)
            current = []
    if current:
        tables.append(current)
    return tables


# parse the coverage matrix and check it against detections, in both directions
def validate_matrix(detections: list[dict], problems: list):
    if not MATRIX_FILE.is_file():
        return
    where = rel(MATRIX_FILE)
    text = MATRIX_FILE.read_text(encoding="utf-8", errors="ignore")

    tables = [t for t in find_markdown_tables(text) if t and t[0][1] and t[0][1][0] == "Rule File"]
    if len(tables) != 1:
        problems.append(f"{where} must contain exactly one table whose first column is 'Rule File' (found {len(tables)})")
        return
    table = tables[0]

    header = table[0][1]
    if header != MATRIX_COLUMNS:
        problems.append(f"{where} header must be: | {' | '.join(MATRIX_COLUMNS)} |")
        return

    if len(table) < 2 or not all(re.fullmatch(r":?-{3,}:?", c) for c in table[1][1]):
        problems.append(f"{where}: matrix table is missing its |---| separator row")
        return

    by_stem = {d["stem"]: d for d in detections}
    column = {name: i for i, name in enumerate(MATRIX_COLUMNS)}
    rows = {}

    for number, cells in table[2:]:
        if len(cells) != len(MATRIX_COLUMNS):
            problems.append(f"{where}:{number} has {len(cells)} cells, expected {len(MATRIX_COLUMNS)}")
            continue

        match = re.fullmatch(r"`([^`]+)`", cells[column["Rule File"]])
        if not match:
            problems.append(f"{where}:{number} Rule File must be the detection stem in backticks")
            continue
        stem = match.group(1)

        if stem in rows:
            problems.append(f"{where}:{number} duplicate row for `{stem}` (first on line {rows[stem]})")
            continue
        rows[stem] = number

        detection = by_stem.get(stem)
        if detection is None:
            problems.append(f"{where}:{number} row `{stem}` does not match any detection file")
            continue

        technique = cells[column["Technique"]]
        if technique != detection["technique"]:
            problems.append(
                f"{where}:{number} `{stem}` technique is '{technique}', "
                f"expected '{detection['technique']}'"
            )

        if not re.fullmatch(r"[1-5]", cells[column["Score"]]):
            problems.append(f"{where}:{number} `{stem}` Score must be an integer 1-5, got '{cells[column['Score']]}'")

        for name in ("Tactic", "Detection", "Data Source", "Platform", "Alert Logic"):
            if not cells[column[name]]:
                problems.append(f"{where}:{number} `{stem}` has an empty '{name}' cell")

    # every detection needs exactly one row
    for d in detections:
        if d["stem"] not in rows:
            problems.append(f"{rel(d['path'])} has no row in {where}")


# show pending Security Onion changes against the state file (informational)
def report_security_onion_changes(saved_state: dict, problems: list):
    repo_state = collect_security_onion_repo_rules(problems)
    changes = diff_security_onion_rules(repo_state, saved_state)

    if not changes:
        log("No Security Onion changes pending against the state file")
        return

    log(f"{len(changes)} Security Onion change(s) pending against the state file:")
    for change in changes:
        log(f"  {format_change(change)}")
    log("deploy_to_securityonion.py applies one change per run and refuses more")


def main():
    problems = []

    validate_required_paths(problems)
    saved_state = load_state(problems)

    detections = collect_detections(problems)
    validate_splunk_detections(detections, problems)
    validate_sigma_tags(detections, problems)
    validate_suricata_sids(saved_state, problems)
    if SCENARIOS_DIR.is_dir():
        validate_scenarios(detections, problems)
    validate_matrix(detections, problems)
    report_security_onion_changes(saved_state, problems)

    if problems:
        for problem in problems:
            print(f"[FAIL] {problem}")
        fail(f"Repository validation found {len(problems)} problem(s)")

    log(f"Validated {len(detections)} detection(s)")
    print("[PASS] Repository validation succeeded")


if __name__ == "__main__":
    main()
