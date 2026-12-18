"""
Prints the next free Suricata SID.

SIDs in the repo and in the state file both count as used. The result is
always above the highest one, so lower retired SIDs are never handed out again.
"""

from detection_common import extract_sid, list_suricata_files, load_state

AUTO_SID_START = 1_000_000

# collect all SIDs currently defined in the repo rules
def collect_repo_sids() -> set[int]:
    sids = set()
    for path in list_suricata_files():
        sid = extract_sid(path.read_text(encoding="utf-8", errors="ignore"))
        if sid:
            sids.add(int(sid))
    return sids


# collect all SIDs currently defined in the state file
def collect_state_sids() -> set[int]:
    sids = set()
    for content in load_state().get("suricata", {}).values():
        sid = extract_sid(content)
        if sid:
            sids.add(int(sid))
    return sids


# print one above the highest SID in the repo or state file
def main():
    all_sids = collect_repo_sids() | collect_state_sids()

    if not all_sids:
        print(AUTO_SID_START)
        return

    print(max(max(all_sids) + 1, AUTO_SID_START))


if __name__ == "__main__":
    main()
