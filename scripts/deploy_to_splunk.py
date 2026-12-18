"""
Deploys Splunk detections as scheduled alerts via REST API.

- Parses detection metadata from SPL files
- Creates or updates saved searches
- Configures alerting and scheduling
"""

import os
import requests

from detection_common import fail, list_splunk_files, parse_splunk_detection

# Splunk connection settings
SPLUNK_BASE_URL = os.getenv("SPLUNK_BASE_URL", "").rstrip("/")
SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME", "")
SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD", "")
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")

# default search window: on a */5 schedule each run searches the 5 minutes
# that ended 5 minutes ago, so windows are contiguous and late-indexed events
# have a 5 minute buffer to arrive. A detection can override these with
# `# earliest_time:` and `# latest_time:` metadata.
DEFAULT_EARLIEST_TIME = "-10m@m"
DEFAULT_LATEST_TIME = "-5m@m"

# the lab Splunk instance uses a self-signed certificate
requests.packages.urllib3.disable_warnings()


# create an authenticated Splunk REST session
def splunk_session():
    # validate required Splunk connection settings
    if not SPLUNK_BASE_URL or not SPLUNK_USERNAME or not SPLUNK_PASSWORD:
        fail("Missing SPLUNK_BASE_URL, SPLUNK_USERNAME, or SPLUNK_PASSWORD environment variables")

    # validate alert recipient config (for email alerts)
    if not ALERT_EMAIL_TO:
        fail("ALERT_EMAIL_TO environment variable is not set")

    # create reusable HTTP session for Splunk REST API calls
    s = requests.Session()
    s.auth = (SPLUNK_USERNAME, SPLUNK_PASSWORD)
    # self-signed lab certificate
    s.verify = False
    return s


# build REST endpoint for retrieving a specific saved search
def get_saved_search(session, owner: str, app: str, name: str):
    url = f"{SPLUNK_BASE_URL}/servicesNS/{owner}/{app}/saved/searches/{requests.utils.quote(name, safe='')}"
    return session.get(url, params={"output_mode": "json"})


# build full REST payload used for create and update operations
def build_payload(metadata: dict, query: str):
    return {
        # alert name, query and description
        "name": metadata["name"],
        "search": query,
        "description": f'{metadata["description"]} | MITRE {metadata["mitre"]}',

        # configure scheduled alert
        "is_scheduled": "1",
        "cron_schedule": metadata["cron_schedule"],
        "disabled": metadata["disabled"],

        # alert triggers whenever result count is greater than zero
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "alert.track": "1",

        # search window and job retention settings
        "dispatch.earliest_time": metadata.get("earliest_time", DEFAULT_EARLIEST_TIME),
        "dispatch.latest_time": metadata.get("latest_time", DEFAULT_LATEST_TIME),
        "dispatch.ttl": "2p",

        # email action settings for Splunk alert notifications
        "actions": "email",
        "action.email": "1",
        "action.email.to": ALERT_EMAIL_TO,
        "action.email.subject": metadata["email_subject"],
        "action.email.message": metadata["email_message"],
        "action.email.include.results_link": "1",
        "action.email.include.search": "1",
        "action.email.include.trigger": "1",
        "action.email.format": "table",
        "action.email.sendresults": "1",
        "action.email.inline": "1",
        "action.email.maxresults": "10",
    }


# create a saved search
def create_saved_search(session, owner: str, app: str, metadata: dict, query: str):
    # build REST endpoint for creating new saved search
    url = f"{SPLUNK_BASE_URL}/servicesNS/{owner}/{app}/saved/searches"
    # reuse standard alert payload
    data = build_payload(metadata, query)
    # submit creation (POST) request
    return session.post(url, data=data)

# update an existing saved search
def update_saved_search(session, owner: str, app: str, metadata: dict, query: str):
    # build REST endpoint for updating an existing saved search
    url = f"{SPLUNK_BASE_URL}/servicesNS/{owner}/{app}/saved/searches/{requests.utils.quote(metadata['name'], safe='')}"
    # reuse the standard alert payload
    data = build_payload(metadata, query)
    # the name identifies the saved search and cannot change on update
    data.pop("name", None)
    # submit update request
    return session.post(url, data=data)


# deploy every Splunk detection as a scheduled alert
def main():
    # collect all Splunk detection files from the MITRE directory
    detection_files = list_splunk_files()
    # fail if no detection content exists to deploy
    if not detection_files:
        fail("No .spl files found")

    # create authenticated Splunk API session
    session = splunk_session()
    # app-level object (owner 'nobody')
    owner = "nobody"

    for path in detection_files:
        # parse metadata and SPL query
        metadata, query = parse_splunk_detection(path)
        app = metadata["app"]
        name = metadata["name"]

        print(f"[INFO] Processing {path.name} -> alert '{name}'")
        print(f"[DEBUG] App={app} Owner={owner}")
        print(
            "[DEBUG] Window="
            f"{metadata.get('earliest_time', DEFAULT_EARLIEST_TIME)} to "
            f"{metadata.get('latest_time', DEFAULT_LATEST_TIME)}"
        )
        print(f"[DEBUG] Query={query[:200]}")

        # check whether the saved search already exists in Splunk
        existing = get_saved_search(session, owner, app, name)
        print(f"[DEBUG] Existence check status={existing.status_code}")

        # saved search exists: update it in place
        if existing.status_code == 200:
            r = update_saved_search(session, owner, app, metadata, query)
            if r.ok:
                print(f"[PASS] Updated alert: {name}")
            else:
                fail(f"Failed to update {name}: {r.status_code} {r.text}")
        elif existing.status_code == 404:
            # saved search does not exist yet, so create it
            r = create_saved_search(session, owner, app, metadata, query)
            if r.ok:
                print(f"[PASS] Created alert: {name}")
            else:
                fail(f"Failed to create {name}: {r.status_code} {r.text}")
        else:
            # any other status code is unexpected and should fail this pipeline
            fail(f"Unexpected response checking {name}: {existing.status_code} {existing.text}")


if __name__ == "__main__":
    main()