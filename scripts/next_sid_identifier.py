from detection_common import extract_sid, list_suricata_files, load_state

AUTO_SID_START = 1_000_000

"""
This is a very simple helper for identifying the next available SID for Suricata rules.
As the rules file grows, finding next available SID can be tedious.

SIDs in the repo and in the state file both count as used. The result is
always above the highest one, so lower retired SIDs are never handed out again.
"""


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


# take repo SIDs, state SIDs, then get the highest number, +1, then return
def main():
    all_sids = collect_repo_sids() | collect_state_sids()

    if not all_sids:
        print(AUTO_SID_START)
        return

    print(max(max(all_sids) + 1, AUTO_SID_START))


if __name__ == "__main__":
    main()
