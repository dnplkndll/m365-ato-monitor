"""Sign-in methods added in Microsoft Entra ID, from the Entra directory audit log.

Microsoft writes the registration of a passkey (FIDO2), Windows Hello for Business, a platform
credential (macOS) and passwordless phone sign-in only to the Entra directory audit log (Graph
/auditLogs/directoryAudits). The unified audit log, which the rest of the monitor reads, has no
record of them. A person with a user's password and MFA can add their own passkey, and it still
signs in after a password reset. Phone and Authenticator app changes are in both logs: the MFA
change check reads them from the unified audit log, so this module leaves them out.

The directory audit log needs no Entra ID P1 license and keeps 7 days of records (30 with P1).
Permission: AuditLog.Read.All (Graph application permission, read only; with P1 it also reads
the sign-in logs). It is an option: ./install.ps1 -EntraAuditLog yes sets ENTRA_AUDIT_LOG.

poll() reads at most every POLL_MINUTES, oldest first, from OVERLAP before the end of the last
read: Entra can publish a record some minutes late, and the dedup drops a record that an earlier
read found (_keep_ids keeps its ID). to_records() makes one record, in the shape that the detectors read, for each method
added or removed (Microsoft writes two to four records for one passkey).

No function raises.
"""

import json
import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import quote

import config
from compromise_detector import METHOD_ADDED, METHOD_REMOVED
from o365_client import token_manager

_GRAPH = "https://graph.microsoft.com/v1.0"
_URL = f"{_GRAPH}/auditLogs/directoryAudits"
ROLE = "AuditLog.Read.All"
_SERVICES = ("Authentication Methods", "Device Registration Service")
POLL_MINUTES = 10
# Failed reads in a row that log a warning, not an error. After a grant, a cached token can lack the
# role for some minutes; a later failure logs an error each read, so the errors alert starts.
QUIET_FAILURES = 2
# Less than DEDUP_WINDOW_MINUTES (60): a record that an earlier read found is still in the dedup keys.
OVERLAP = timedelta(minutes=50)
RETENTION = timedelta(days=7)    # without Entra ID P1
PAGE_SIZE = 500
MAX_PAGES = 10
GROUP_SECONDS = 120              # the records of one registration are seconds apart
# A read can find only some records of one method; a later read finds the rest. The ID of each
# record is kept this long, so that the later read gives the same ID (see _keep_ids).
KEEP_IDS = OVERLAP + timedelta(hours=1)
MAX_KEPT_IDS = 200               # an entity property holds at most 64 KiB
_STATE_ROW = "entra-audit"
_TS = "%Y-%m-%dT%H:%M:%SZ"

# Checked first. Microsoft names a passkey "Fido2", "Fido" or "Passkey" in different records.
_METHODS = (
    (re.compile(r"passwordless phone", re.I), "passwordless phone sign-in"),
    (re.compile(r"passkey|fido", re.I), "passkey"),
    (re.compile(r"windows hello", re.I), "Windows Hello for Business"),
    (re.compile(r"platform credential", re.I), "platform credential"),
    (re.compile(r"temporary ?access ?pass", re.I), "Temporary Access Pass"),
)
# In the unified audit log too (the MFA change check), or not a sign-in method (email and
# security questions only reset a password).
_SKIP = re.compile(r"phone|sms|voice|call|authenticator|appcode|appnotification|oath|email|security question", re.I)
_ADDED = {"user registered security info", "admin registered security info"}
_REMOVED = {"user deleted security info", "admin deleted security info"}


def enabled() -> bool:
    return config.entra_audit_log()


# -----------------------------------------------------------------------------
# Records
# -----------------------------------------------------------------------------

def _time(value) -> Optional[datetime]:
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(value or "").strip()).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _details(item: dict) -> dict:
    return {str(d.get("key")): str(d.get("value") or "") for d in item.get("additionalDetails") or []
            if isinstance(d, dict)}


def _target(item: dict, names: Optional[dict] = None) -> tuple:
    """(UPN, object ID) of the user that the record changes. ``names``: see _initiator."""
    for t in item.get("targetResources") or []:
        if isinstance(t, dict) and str(t.get("type") or "").lower() == "user":
            object_id = str(t.get("id") or "").strip()
            upn = str(t.get("userPrincipalName") or "").strip() or (names or {}).get(object_id.lower(), "")
            return upn, object_id
    return "", ""


def _initiator(item: dict, names: Optional[dict] = None) -> tuple:
    """(actor, IP, app): the user who made the change (else the app), the user's IP, and the app.

    A record can name the user by object ID only: ``names`` (from _names) gives the UPN, else the
    actor is the object ID.
    """
    by = item.get("initiatedBy") or {}
    user = by.get("user") if isinstance(by.get("user"), dict) else {}
    app = by.get("app") if isinstance(by.get("app"), dict) else {}
    app_name = str(app.get("displayName") or "").strip()
    user_id = str(user.get("id") or "").strip()
    upn = str(user.get("userPrincipalName") or "").strip() or (names or {}).get(user_id.lower(), "")
    actor = upn or user_id or app_name or "Unknown"
    return actor, str(user.get("ipAddress") or "").strip(), app_name


def _names(items: list) -> dict:
    """{object ID: UPN} from every record of the read, including records that make no finding.

    A Device Registration Service record can have the user's object ID and no UPN (seen for
    "Delete passwordless phone sign-in credential"), while an Authentication Methods record of the
    same change names the user.
    """
    names = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        by = item.get("initiatedBy") or {}
        users = [t for t in item.get("targetResources") or [] if isinstance(t, dict)
                 and str(t.get("type") or "").lower() == "user"]
        if isinstance(by.get("user"), dict):
            users.append(by["user"])
        for u in users:
            object_id = str(u.get("id") or "").strip().lower()
            upn = str(u.get("userPrincipalName") or "").strip()
            if object_id and upn:
                names.setdefault(object_id, upn)
    return names


def _kind(item: dict) -> Optional[tuple]:
    """(operation, method) for a sign-in method added or removed, or None."""
    activity = str(item.get("activityDisplayName") or "").strip()
    reason = str(item.get("resultReason") or "").strip()
    details = _details(item)
    method_type = " ".join(t for t in (details.get("AuthenticationMethodType"),
                                       details.get("AuthenticationMethod")) if t)
    if item.get("loggedByService") == "Device Registration Service":
        lower = activity.lower()
        op = METHOD_ADDED if lower.startswith("add ") else (
            METHOD_REMOVED if lower.startswith(("delete ", "remove ")) else None)
        method = next((name for pattern, name in _METHODS if pattern.search(activity)), None)
        return (op, method) if op and method else None
    if activity.lower() in _ADDED:
        op = METHOD_ADDED
    elif activity.lower() in _REMOVED:
        op = METHOD_REMOVED
    else:
        return None
    text = f"{method_type} {reason}"
    for pattern, name in _METHODS:
        if pattern.search(text):
            return op, name
    if _SKIP.search(text):
        return None
    # A type that this module does not know: alert. The record that only says "User registered
    # security info" follows every registration (the record of the method came before it).
    specific = method_type or ("" if reason.lower() in _ADDED | _REMOVED else reason)
    specific = re.sub(r"^(user|admin) (registered|deleted) ", "", specific, flags=re.I).strip()
    return (op, f"sign-in method ({specific[:80]})") if specific else None


def _value(raw) -> str:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        value = raw
    return str(value or "").strip() if not isinstance(value, (list, dict)) else ""


def _detail(item: dict) -> str:
    """'YubiKey 5 Series, device-bound, named "Work key"' from the passkey record, else ''."""
    props = {}
    for t in item.get("targetResources") or []:
        for p in (t or {}).get("modifiedProperties") or []:
            if isinstance(p, dict):
                props[str(p.get("displayName") or "")] = _value(p.get("newValue"))
    kind = {"devicebound": "device-bound", "synced": "synced"}.get(
        props.get("Fido2AuthenticationMethod.PasskeyType", "").lower().replace("-", ""), "")
    model = props.get("Fido2AuthenticationMethod.Model", "")
    name = props.get("Fido2AuthenticationMethod.DisplayName", "")
    if not kind:
        found = re.search(r"\((device-bound|synced)\)", str(item.get("activityDisplayName") or ""), re.I)
        kind = found.group(1).lower() if found else ""
    parts = [model[:60], kind] + ([f'named "{name[:40]}"'] if name else [])
    return ", ".join(p for p in parts if p)


def to_records(items: list) -> list:
    """One record for each sign-in method added or removed, in the shape that the detectors read.

    The records of one method (the Device Registration Service record and one to three
    Authentication Methods records) are seconds apart: one user, one kind, GROUP_SECONDS from the
    first. A later read can find more records of the same method; the record ID must not change
    (see _group_id).
    """
    events = []
    names = _names(items)
    for item in items or []:
        if not isinstance(item, dict) or str(item.get("result") or "").lower() != "success":
            continue
        kind = _kind(item)
        when = _time(item.get("activityDateTime"))
        if not kind or when is None:
            continue
        upn, object_id = _target(item, names)
        if "#ext#" in upn.lower():
            continue   # a guest: its sign-in methods are in its home tenant
        events.append((when, upn.lower() or object_id or str(item.get("id")), kind, item))
    events.sort(key=lambda e: e[0])
    groups, last = [], {}
    for when, who, kind, item in events:
        group = last.get((who, kind))
        if group and (when - group[0][0]).total_seconds() <= GROUP_SECONDS:
            group.append((when, item))
        else:
            last[(who, kind)] = [(when, item)]
            groups.append((kind, last[(who, kind)]))
    return [_record(kind, group, names) for kind, group in groups]


def _group_id(items: list) -> str:
    """The correlation ID that most records of the group have (the Device Registration Service record
    and the Authentication Methods record with the passkey's details share one), else the one of the
    record with the most details. The "User registered Passkey" record has its own ID and a time
    without fractions, so it can sort first: the first record's ID would change when a later read
    finds the other records.
    """
    def ref(item):
        return str(item.get("correlationId") or item.get("id") or "")
    counts = Counter(ref(i) for i in items)
    best = max(items, key=lambda i: (counts[ref(i)], sum(len((t or {}).get("modifiedProperties") or [])
                                                        for t in i.get("targetResources") or [])))
    return ref(best)


def _record(kind: tuple, group: list, names: Optional[dict] = None) -> dict:
    operation, method = kind
    when, first = group[0]
    items = [item for _, item in group]
    targets = [_target(item, names) for item in items]
    upn, object_id = next((t for t in targets if t[0]), targets[0])
    initiators = [_initiator(item, names) for item in items]
    actor, ip, _ = next((i for i in initiators if i[1]), initiators[0])
    app = next((i[2] for i in initiators if i[2]), "")
    who = upn or object_id or "Unknown"
    seen = []
    for item in items:
        reason = str(item.get("resultReason") or "")
        text = f"{item.get('loggedByService')}: {reason if reason and reason != '(blank)' else item.get('activityDisplayName')}"
        if text not in seen:
            seen.append(text)
    return {
        "Id": f"entra-{_group_id(items)}",
        "CreationTime": when.strftime("%Y-%m-%dT%H:%M:%S"),
        "Workload": "AzureActiveDirectory",
        "RecordType": "EntraDirectoryAudit",
        "Operation": operation,
        "ResultStatus": "Success",
        "UserId": actor,
        "ClientIP": ip,
        "ObjectId": who,
        "Target": [{"ID": who, "Type": 5 if upn else 2}],
        "Actor": [{"ID": actor, "Type": 5 if "@" in actor else 1}] + ([{"ID": app, "Type": 1}] if app else []),
        "Method": method,
        "MethodDetail": max(map(_detail, items), key=len),   # the Authentication Methods record has the most
        "App": app,
        "EntraRecords": seen,
    }


# -----------------------------------------------------------------------------
# Read
# -----------------------------------------------------------------------------

def _error(resp) -> str:
    try:
        code = str((resp.json().get("error") or {}).get("code") or "")
    except (ValueError, AttributeError):
        code = ""
    if code == "Authentication_RequestFromNonPremiumTenantOrB2CTenant":
        return f"HTTP {resp.status_code} {code} (Microsoft does not offer this log for this tenant)"
    hint = {403: f" (no admin consent for {ROLE}: run ./install.ps1 -Update -EntraAuditLog yes)",
            429: " (throttled: the next try is later)"}.get(resp.status_code, "")
    return f"HTTP {resp.status_code}{hint}{f' {code}' if code and resp.status_code != 403 else ''}"


def _fetch(start: datetime) -> tuple:
    """(items, error, complete) for the records since ``start`` of the two services, oldest first.

    ``complete`` is False when the read stopped at MAX_PAGES: poll() then continues from the last
    record read (Graph lists the newest first unless asked, and the oldest would be lost).
    """
    services = " or ".join(f"loggedByService eq '{s}'" for s in _SERVICES)
    query = quote(f"activityDateTime ge {start.astimezone(timezone.utc).strftime(_TS)} and ({services})", safe="")
    url = f"{_URL}?$filter={query}&$orderby=activityDateTime%20asc&$top={PAGE_SIZE}"
    items = []
    try:
        token = token_manager.get_graph_token()
        for _ in range(MAX_PAGES):
            if not url.startswith(_GRAPH + "/"):
                return [], "unexpected next page link", True
            resp = config.http.get(url, timeout=30, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code != 200:
                return [], _error(resp), True
            data = resp.json()
            items.extend(i for i in data.get("value") or [] if isinstance(i, dict))
            url = data.get("@odata.nextLink")
            if not url:
                return items, "", True
    except Exception as e:
        return [], type(e).__name__, True
    logging.warning(f"Entra directory audit log: more than {MAX_PAGES * PAGE_SIZE} records since "
                    f"{start:{_TS}}. The next read continues from the last one read.")
    return items, "", False


def _load(events_table) -> dict:
    try:
        return dict(events_table.get_entity(partition_key="system", row_key=_STATE_ROW))
    except Exception:
        return {}


def _save(events_table, state: dict) -> None:
    try:
        events_table.upsert_entity({**state, "PartitionKey": "system", "RowKey": _STATE_ROW})
    except Exception as e:
        logging.warning(f"Could not save the Entra audit log state: {type(e).__name__}")


def poll(events_table, now: datetime) -> tuple:
    """(records, until): the records to check, and the time to pass to save() when they are processed.

    ([], None) when the option is off, the last read was less than POLL_MINUTES ago, or the read failed.
    The first read starts OVERLAP before now, so it also checks the records of the 50 minutes before
    the option was turned on (no older backlog).
    """
    if not enabled() or events_table is None:
        return [], None
    state = _load(events_table)
    checked = _time(state.get("checked_at"))
    if checked and now - checked < timedelta(minutes=POLL_MINUTES):
        return [], None
    until = _time(state.get("until"))
    start = (until or now) - OVERLAP
    floor = now - RETENTION + timedelta(hours=1)
    if start < floor:
        logging.error(f"Coverage gap: Entra directory audit records from {start:{_TS}} to {floor:{_TS}} were "
                      "not checked. The monitor did not read the log for more than 7 days.")
        start = floor
    items, error, complete = _fetch(start)
    failures = int(state.get("failures") or 0) + 1 if error else 0
    state.update({"checked_at": now.isoformat(), "error": error, "failures": failures})
    records = [] if error else _keep_ids(to_records(items), state, now)
    _save(events_table, state)
    if error:
        if error.startswith("HTTP 403"):
            token_manager.drop_graph_token()
        log = logging.warning if failures <= QUIET_FAILURES else logging.error
        log(f"Entra directory audit log not read ({failures} in a row): {error}")
        return [], None
    if complete:
        return records, now
    last = max((t for t in (_time(i.get("activityDateTime")) for i in items) if t), default=None)
    return records, min(last, now) if last else now


def _keep_ids(records: list, state: dict, now: datetime) -> list:
    """Give a record the ID (and time) of a record of an earlier read for the same method.

    The first read can find only the "User registered Passkey" record, which has its own
    correlation ID; a later read finds the other records too, and _group_id would choose another
    ID. A new ID is a new alert. Same user, operation and method, GROUP_SECONDS apart: same ID.
    Keeps the IDs of KEEP_IDS in ``state["kept_ids"]`` (saved by poll()).
    """
    try:
        kept = [k for k in json.loads(state.get("kept_ids") or "[]")
                if isinstance(k, dict) and (_time(k.get("at")) or now - KEEP_IDS) > now - KEEP_IDS]
    except (TypeError, ValueError):
        kept = []
    for record in records:
        key = [str(record.get("ObjectId") or "").lower(), record.get("Operation"), record.get("Method")]
        at = _time(record.get("CreationTime")) or now
        match = next((k for k in kept if k.get("key") == key
                      and abs(((_time(k.get("at")) or now) - at).total_seconds()) <= GROUP_SECONDS), None)
        if match:
            record["Id"], record["CreationTime"] = match["id"], match["time"]
        else:
            kept.append({"key": key, "at": at.isoformat(), "id": record["Id"], "time": record["CreationTime"]})
    state["kept_ids"] = json.dumps(kept[-MAX_KEPT_IDS:])
    return records


def save(events_table, until: datetime) -> None:
    """The records up to ``until`` are processed: the next read starts OVERLAP before it."""
    state = _load(events_table)
    state["until"] = until.isoformat()
    _save(events_table, state)

