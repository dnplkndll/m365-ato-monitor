"""Sign-in methods added in Entra ID (entra_audit.py): records, the read, and the alert.

tests/records/entra_directory_audit.json holds real records of the Entra directory audit log
(Graph /auditLogs/directoryAudits) of a test tenant. The users, IDs, IPs, key names and the
phone number are replaced. Other users, IDs, and IPs are made up (documentation ranges).
"""

import copy
import json
import os
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest

import alerting
import compromise_detector as cd
import entra_audit as ea
import function_app as fa
import journal
import signin_networks as sn
from tests.fakes import FakeTable

ITEMS = json.loads((Path(__file__).parent / "records" / "entra_directory_audit.json").read_text(encoding="utf-8"))
USER = "victim@contoso.com"
ADMIN = "admin@contoso.com"
# Public test addresses (MaxMind test data): the monitor skips private and documentation ranges,
# and a sign-in method record with such an IP falls back to the sign-ins before it.
HOME = "81.2.69.142"          # the user's usual network
HOME_NEW_ADDR = "81.2.69.160"
NEW = "89.160.20.112"         # a network the user did not use before
CLEAN = {"isocode": "GB", "asn": "AS64500", "organisation": "Home ISP", "proxy": "no", "type": "Residential"}


def _t(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def _of(upn):
    return [i for i in ITEMS if i["targetResources"][0]["userPrincipalName"] == upn]


def passkey(when, ip, user=USER, actor=None, correlation="c0ffee00-0000-4000-8000-000000000001"):
    """The two records of a passkey added in My Sign-ins (Device Registration Service + Authentication
    Methods, from the fixture), for ``user``, made by ``actor`` (default: the user) from ``ip``."""
    items = copy.deepcopy([i for i in _of("user2@contoso.com") if "Fido2" in i["resultReason"]
                           or i["loggedByService"] == "Device Registration Service"])
    for n, item in enumerate(sorted(items, key=lambda i: i["activityDateTime"])):
        item["activityDateTime"] = (when + timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        item["correlationId"] = correlation
        item["initiatedBy"]["user"].update({"userPrincipalName": actor or user, "ipAddress": ip})
        item["targetResources"][0]["userPrincipalName"] = user
    return items


def signin(ip, when, user=USER):
    return {"Id": f"s-{ip}-{_t(when)}", "Operation": "UserLoggedIn", "RecordType": 15, "UserId": user,
            "ClientIP": ip, "CreationTime": _t(when), "ResultStatus": "Success"}


# -----------------------------------------------------------------------------
# Records
# -----------------------------------------------------------------------------

class TestRecords:
    def test_one_record_for_each_method(self):
        records = ea.to_records(ITEMS)
        assert [(r["ObjectId"], r["Method"]) for r in records] == [
            ("user6@contoso.com", "passkey"), ("user3@contoso.com", "passwordless phone sign-in"),
            ("user1@contoso.com", "passkey"), ("user2@contoso.com", "passkey")]
        first = records[2]
        assert first["Operation"] == cd.METHOD_ADDED
        assert first["MethodDetail"] == 'YubiKey 5 Series with NFC (Consumer Profile), device-bound, named "Key 1"'
        assert first["UserId"] == "user1@contoso.com" and first["ClientIP"] == "203.0.113.13"
        assert first["CreationTime"] == "2026-12-07T15:58:22"
        assert len(first["EntraRecords"]) == 3   # Device Registration Service, "Fido2" and "Passkey"

    def test_phone_authenticator_failed_and_summary_records_make_none(self):
        # user2 also registered a phone and deleted Authenticator; user4 deleted Authenticator; user5 failed.
        # The unified audit log has phone and Authenticator changes: the MFA change check reads them there.
        users = [r["ObjectId"] for r in ea.to_records(ITEMS)]
        assert users.count("user2@contoso.com") == 1
        assert "user4@contoso.com" not in users and "user5@contoso.com" not in users

    def test_id_does_not_change_with_order_or_a_late_record(self):
        ids = {r["ObjectId"]: r["Id"] for r in ea.to_records(ITEMS)}
        shuffled = ITEMS[:]
        random.Random(7).shuffle(shuffled)
        assert {r["ObjectId"]: r["Id"] for r in ea.to_records(shuffled)} == ids
        # A read before the Device Registration Service record was published. The "Passkey"
        # record (its own ID, a time without fractions) then sorts first.
        early = [i for i in _of("user1@contoso.com") if i["loggedByService"] != "Device Registration Service"]
        assert [r["Id"] for r in ea.to_records(early)] == [ids["user1@contoso.com"]]

    def test_two_passkeys_minutes_apart_are_two_records(self):
        now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
        items = passkey(now, HOME) + passkey(now + timedelta(minutes=5), HOME,
                                             correlation="c0ffee00-0000-4000-8000-000000000002")
        assert len(ea.to_records(items)) == 2

    def _am(self, reason, activity="User registered security info", method_type=None, actor=USER, user=USER):
        details = [{"key": "AuthenticationMethodType", "value": method_type}] if method_type else []
        return {"id": f"am-{reason}", "correlationId": f"corr-{reason}", "result": "success",
                "resultReason": reason, "activityDisplayName": activity, "activityDateTime": "2026-12-07T10:00:00Z",
                "loggedByService": "Authentication Methods", "additionalDetails": details,
                "initiatedBy": {"user": {"userPrincipalName": actor, "ipAddress": HOME}},
                "targetResources": [{"type": "User", "userPrincipalName": user, "modifiedProperties": []}]}

    def test_admin_temporary_access_pass(self):
        [record] = ea.to_records([self._am("Admin registered temporary access pass method for user",
                                           "Admin registered security info", actor=ADMIN)])
        assert record["Method"] == "Temporary Access Pass" and record["UserId"] == ADMIN
        assert record["ObjectId"] == USER

    def test_unknown_type_alerts(self):
        [record] = ea.to_records([self._am("User registered QR code PIN", method_type="QrCodePin")])
        assert record["Method"] == "sign-in method (QrCodePin)"

    def test_removed_passkey(self):
        [record] = ea.to_records([self._am("User deleted Fido2 Authentication Method", "User deleted security info")])
        assert record["Operation"] == cd.METHOD_REMOVED and record["Method"] == "passkey"

    def test_record_with_an_object_id_only_gets_the_name_from_another_record(self):
        # Seen in a second tenant: "Delete passwordless phone sign-in credential" (Device Registration
        # Service) has the user's object ID and no UPN; an Authentication Methods record of the same
        # change names the user, and it makes no finding itself (an Authenticator app removed).
        oid = "f0000000-0000-4000-8000-0000000000aa"
        drs = {"id": "drs-1", "activityDateTime": "2026-12-08T12:43:04.75Z", "result": "success",
               "loggedByService": "Device Registration Service", "correlationId": "c-1",
               "activityDisplayName": "Add passwordless phone sign-in credential",
               "initiatedBy": {"user": {"id": oid, "userPrincipalName": None, "ipAddress": HOME}},
               "targetResources": [{"id": oid, "type": "User", "userPrincipalName": None, "modifiedProperties": []}]}
        am = {"id": "am-1", "activityDateTime": "2026-12-08T12:43:06Z", "result": "success",
              "loggedByService": "Authentication Methods", "correlationId": "c-1",
              "activityDisplayName": "User deleted security info",
              "resultReason": "User deleted Microsoft Authenticator Authentication Method",
              "initiatedBy": {"user": {"id": oid, "userPrincipalName": USER, "ipAddress": HOME}},
              "targetResources": [{"id": oid, "type": "User", "userPrincipalName": USER, "modifiedProperties": []}]}
        [record] = ea.to_records([drs, am])
        assert record["ObjectId"] == USER and record["UserId"] == USER
        [alone] = ea.to_records([drs])
        assert alone["ObjectId"] == oid and alone["UserId"] == oid      # never "Unknown"

    def test_guest_is_left_out(self):
        assert ea.to_records([self._am("User registered Passkey", user="x_fabrikam.com#EXT#@contoso.com")]) == []

    def test_bad_input_makes_no_record(self):
        assert ea.to_records([None, "x", {}, {"result": "success", "activityDateTime": "not a time"}]) == []


# -----------------------------------------------------------------------------
# Detector
# -----------------------------------------------------------------------------

class TestDetector:
    def test_passkey_added(self):
        [record] = ea.to_records(_of("user2@contoso.com"))
        [finding] = cd.detect_sign_in_method_registrations([record])
        assert finding["type"] == "mfa_change" and finding["severity"] == "medium"
        assert finding["needs_context"] and not finding.get("list_only")
        assert finding["user"] == finding["target"] == finding["actor"] == "user2@contoso.com"
        assert finding["ip"] == "203.0.113.15"
        assert finding["description"] == (
            'A passkey (YubiKey 5 Series with NFC (Consumer Profile), device-bound, named "Key 2") was added to '
            "user2@contoso.com. It signs in without the password, and a password reset does not remove it. "
            "By the user, or by someone with the user's sign-in, from 203.0.113.15.")

    def test_admin_adds_a_method_for_another_user(self):
        now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
        [finding] = cd.detect_sign_in_method_registrations(ea.to_records(passkey(now, NEW, actor=ADMIN)))
        assert finding["user"] == USER and finding["actor"] == ADMIN
        assert f"Changed by {ADMIN}, from {NEW}." in finding["description"]

    def test_removed_is_listed_only(self):
        record = {**ea.to_records(_of("user2@contoso.com"))[0], "Operation": cd.METHOD_REMOVED}
        [finding] = cd.detect_sign_in_method_registrations([record])
        assert finding["list_only"] and "was removed from user2@contoso.com" in finding["description"]

    def test_other_records_make_none(self):
        assert cd.detect_sign_in_method_registrations([signin(HOME, datetime.now(timezone.utc))]) == []

    def test_install_roles(self):
        with patch.dict(os.environ, {"ENTRA_AUDIT_LOG": "true"}):
            assert "AuditLog.Read.All" in cd.install_roles()
        with patch.dict(os.environ, {"ENTRA_AUDIT_LOG": "false"}):
            assert "AuditLog.Read.All" not in cd.install_roles()


# -----------------------------------------------------------------------------
# Read
# -----------------------------------------------------------------------------

def _resp(status, body):
    r = MagicMock(status_code=status)
    r.json.return_value = body
    return r


@pytest.fixture
def graph():
    http = MagicMock()
    with patch.dict(os.environ, {"ENTRA_AUDIT_LOG": "true"}), \
            patch("entra_audit.config.http", http), \
            patch("entra_audit.token_manager.get_graph_token", return_value="token"):
        yield http


class TestPoll:
    NOW = datetime(2026, 12, 7, 17, 0, tzinfo=timezone.utc)

    def test_off_reads_nothing(self):
        http = MagicMock()
        with patch.dict(os.environ, {"ENTRA_AUDIT_LOG": ""}), patch("entra_audit.config.http", http):
            assert ea.poll(FakeTable(), self.NOW) == ([], None)
        http.get.assert_not_called()

    def test_first_read_starts_overlap_before_now(self, graph):
        graph.get.return_value = _resp(200, {"value": ITEMS})
        table = FakeTable()
        records, until = ea.poll(table, self.NOW)
        assert len(records) == 4 and until == self.NOW
        url = graph.get.call_args[0][0]
        assert url.startswith("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$filter=")
        assert "2026-12-07T16%3A10%3A00Z" in url and "Device%20Registration%20Service" in url
        assert "$orderby=activityDateTime%20asc" in url      # oldest first: a capped read can continue

    def test_a_read_that_stops_at_the_page_limit_continues_from_its_last_record(self, graph):
        page = {"value": ITEMS[:2], "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/x?$skiptoken=1"}
        graph.get.return_value = _resp(200, page)
        with patch("entra_audit.MAX_PAGES", 2):
            _, until = ea.poll(FakeTable(), self.NOW)
        last = max(ea._time(i["activityDateTime"]) for i in ITEMS[:2])
        assert until == last and graph.get.call_count == 2

    def test_a_method_read_in_two_parts_keeps_its_first_id(self, graph):
        # The first read finds only "User registered Passkey" (its own correlation ID); the next read,
        # in the overlap, finds the Device Registration Service and Fido2 records too.
        mine = _of("user1@contoso.com")
        twin = [i for i in mine if i.get("resultReason") == "User registered Passkey"]
        assert twin and len(mine) > len(twin)
        table = FakeTable()
        graph.get.return_value = _resp(200, {"value": twin})
        [first] = ea.poll(table, self.NOW)[0]
        graph.get.return_value = _resp(200, {"value": mine})
        later = ea.poll(table, self.NOW + timedelta(minutes=10))[0]
        [again] = [r for r in later if r["ObjectId"] == "user1@contoso.com" and r["Operation"] == cd.METHOD_ADDED]
        assert again["Id"] == first["Id"] and again["CreationTime"] == first["CreationTime"]
        assert again["MethodDetail"]                                         # the later read's details

    def test_waits_poll_minutes_and_starts_overlap_before_the_saved_time(self, graph):
        graph.get.return_value = _resp(200, {"value": []})
        table = FakeTable()
        ea.poll(table, self.NOW)
        ea.save(table, self.NOW)
        assert ea.poll(table, self.NOW + timedelta(minutes=5)) == ([], None)
        assert graph.get.call_count == 1
        ea.poll(table, self.NOW + timedelta(minutes=11))
        assert "2026-12-07T16%3A10%3A00Z" in graph.get.call_args[0][0]   # the saved time, not the last read

    def test_follows_next_links_on_graph_only(self, graph):
        graph.get.side_effect = [
            _resp(200, {"value": ITEMS[:5], "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/x?$skiptoken=1"}),
            _resp(200, {"value": ITEMS[5:]})]
        assert len(ea.poll(FakeTable(), self.NOW)[0]) == 4
        graph.get.side_effect = [_resp(200, {"value": ITEMS, "@odata.nextLink": "https://evil.example/next"})]
        assert ea.poll(FakeTable(), self.NOW) == ([], None)

    def test_no_permission_gets_a_new_token_and_logs_an_error_from_the_third_read(self, graph, caplog):
        # Just after the grant, a cached token can still lack the role: a warning, and a new token.
        # Still failing at the third read: an error each read, so the errors alert starts.
        graph.get.return_value = _resp(403, {"error": {"code": "Authorization_RequestDenied"}})
        table = FakeTable()
        with patch("entra_audit.token_manager.drop_graph_token") as drop:
            assert ea.poll(table, self.NOW) == ([], None)
            assert ea.poll(table, self.NOW + timedelta(minutes=5)) == ([], None)   # waits POLL_MINUTES
            assert graph.get.call_count == 1
            ea.poll(table, self.NOW + timedelta(minutes=10))
            assert drop.call_count == 2
            assert [r.levelname for r in caplog.records] == ["WARNING", "WARNING"]
            assert "AuditLog.Read.All: run ./install.ps1 -Update -EntraAuditLog yes" in caplog.text
            ea.poll(table, self.NOW + timedelta(minutes=20))
        assert caplog.records[-1].levelname == "ERROR" and "(3 in a row)" in caplog.text
        graph.get.return_value = _resp(200, {"value": []})
        assert ea.poll(table, self.NOW + timedelta(minutes=30)) == ([], self.NOW + timedelta(minutes=30))
        graph.get.return_value = _resp(403, {"error": {"code": "Authorization_RequestDenied"}})
        caplog.clear()
        with patch("entra_audit.token_manager.drop_graph_token"):
            ea.poll(table, self.NOW + timedelta(minutes=40))
        assert caplog.records[-1].levelname == "WARNING"                          # the count starts again

    def test_gap_past_the_retention_is_logged(self, graph, caplog):
        graph.get.return_value = _resp(200, {"value": []})
        table = FakeTable()
        ea.save(table, self.NOW - timedelta(days=9))
        ea.poll(table, self.NOW)
        assert "Coverage gap: Entra directory audit records" in caplog.text
        assert "2026-11-30T18%3A00%3A00Z" in graph.get.call_args[0][0]

    def test_network_error_is_not_raised_and_the_next_read_is_at_the_usual_time(self, graph):
        graph.get.side_effect = ConnectionError("down")
        table = FakeTable()
        with patch("entra_audit.token_manager.drop_graph_token") as drop:
            assert ea.poll(table, self.NOW) == ([], None)
        drop.assert_not_called()                                                   # only a 403 gets a new token
        graph.get.side_effect = None
        graph.get.return_value = _resp(200, {"value": []})
        assert ea.poll(table, self.NOW + timedelta(minutes=10)) == ([], self.NOW + timedelta(minutes=10))


class TestMonitorRun:
    """audit_log_monitor: the Entra records join the compromise check; the read is saved after a good run."""

    NOW = datetime(2026, 12, 7, 17, 0, tzinfo=timezone.utc)

    @pytest.fixture
    def run(self):
        record = ea.to_records(passkey(self.NOW - timedelta(minutes=5), HOME))[0]
        with patch("function_app._get_table_clients", return_value=(FakeTable(), None)), \
                patch("function_app.fetch_content_records", side_effect=RuntimeError("HTTP 500")), \
                patch("function_app.send_setup_confirmation", return_value=True), \
                patch("function_app._run_login_check"), \
                patch("function_app._run_compromise_check") as compromise, \
                patch("function_app._entra_records", return_value=([record], self.NOW)) as entra, \
                patch("function_app.entra_audit.save") as save:
            yield {"record": record, "compromise": compromise, "entra": entra, "save": save}

    def test_entra_records_are_checked_when_the_unified_audit_log_fails(self, run):
        fa.audit_log_monitor(None)
        assert run["compromise"].call_args.args[3] == [run["record"]]
        run["save"].assert_called_once_with(ANY, self.NOW)

    def test_the_read_is_not_saved_when_the_check_fails(self, run):
        run["compromise"].side_effect = RuntimeError("boom")
        fa.audit_log_monitor(None)
        run["save"].assert_not_called()                 # the next read starts before these records again

    def test_a_read_with_no_records_is_saved(self, run):
        run["entra"].return_value = ([], self.NOW)
        fa.audit_log_monitor(None)
        run["compromise"].assert_not_called()
        run["save"].assert_called_once_with(ANY, self.NOW)


class TestPosture:
    def test_weekly_report_says_whether_passkeys_added_are_checked(self):
        for value, text in (("true", "Checked (Entra directory audit log)"), ("", "Not checked")):
            with patch.dict(os.environ, {"ENTRA_AUDIT_LOG": value}):
                rows = {label: (status, review) for label, status, review in alerting.posture()}
            assert rows["Passkeys added"][0].startswith(text) and rows["Passkeys added"][1] is False


class TestEntraRecords:
    def test_old_record_that_was_processed_is_dropped(self):
        now = datetime(2026, 12, 7, 17, 0, tzinfo=timezone.utc)
        old = ea.to_records(passkey(now - timedelta(minutes=58), HOME))
        recent = ea.to_records(passkey(now - timedelta(minutes=5), HOME, correlation="c0ffee00-0000-4000-8000-0000000000ff"))
        events = FakeTable()
        events.upsert_entity({"PartitionKey": "events", "RowKey": fa.finding_key({"type": "mfa_change", "event": old[0]})})
        with patch("function_app.entra_audit.poll", return_value=(old + recent, now)):
            records, until = fa._entra_records(events, now)
        assert records == recent and until == now


# -----------------------------------------------------------------------------
# Alert: email only with context, as for an MFA method change
# -----------------------------------------------------------------------------

@pytest.mark.usefixtures("settled")
class TestReview:
    def _run(self, ip, *, actor=None, prior=None, prior_user=USER, history_days=30, ip_data=None, home_asn=None):
        now = datetime.now(timezone.utc)
        added = now - timedelta(minutes=60)
        geo, jt = FakeTable(), FakeTable()
        signer = actor or USER
        sn.record(geo, [signin(HOME, now - timedelta(days=history_days), signer)], now - timedelta(days=history_days),
                  asn_lookup=(lambda ips: {i: home_asn for i in ips}) if home_asn else None)
        if prior:
            journal.record(jt, {"type": prior, "severity": "medium", "user": prior_user, "description": "d",
                                "event": {"CreationTime": _t(now - timedelta(days=2))}}, "k-prior", "emailed", now=now)
        with patch("geo_monitor.table_client", return_value=geo), \
                patch("journal.table_client", return_value=jt), \
                patch("function_app.check_ips_batch", return_value=ip_data or {ip: CLEAN}), \
                patch("function_app.send_compromise_alert", return_value=True) as send:
            fa._run_compromise_check(FakeTable(), None, set(), ea.to_records(passkey(added, ip, actor=actor)))
        rows = [r for r in journal.for_user(jt, USER, now - timedelta(days=1)) if r["type"] == "mfa_change"]
        return send, rows

    def test_known_network_sends_no_email(self):
        send, rows = self._run(HOME_NEW_ADDR)
        assert not send.called
        assert rows[0]["status"] == "known sign-in" and f"added from {HOME_NEW_ADDR}" in rows[0]["action"]

    def test_new_network_alerts(self):
        send, _ = self._run(NEW)
        assert send.called
        assert f"Added from {NEW}, a network that the user did not use before" in send.call_args[0][1]

    def test_new_network_of_a_known_provider_sends_no_email(self):
        # A phone on a mobile carrier gets a new network often: clean IP, provider used before.
        send, rows = self._run(NEW, home_asn="AS64500", ip_data={NEW: CLEAN})
        assert not send.called
        assert f"added from {NEW}, a new network of a provider" in rows[0]["action"]

    def test_failed_ip_lookup_is_never_quiet(self):
        send, _ = self._run(HOME_NEW_ADDR, ip_data={"192.0.2.1": CLEAN})
        assert send.called and "The source IP was not checked" in send.call_args[0][1]

    def test_flagged_ip_alerts_high(self):
        vpn = {"isocode": "NL", "asn": "AS64501", "organisation": "Some VPN", "proxy": "yes", "type": "VPN", "risk": 80}
        send, _ = self._run(HOME_NEW_ADDR, ip_data={HOME_NEW_ADDR: vpn})
        assert send.called and send.call_args[0][0]["severity"] == "high"

    def test_learning_period_sends_no_email(self):
        send, rows = self._run(NEW, history_days=3)
        assert not send.called and rows[0]["status"] == "known sign-in"

    def test_prior_alert_makes_it_high(self):
        send, _ = self._run(HOME_NEW_ADDR, prior="inbox_rule")
        assert send.called and send.call_args[0][0]["severity"] == "high"

    def test_admin_from_a_new_network_alerts(self):
        send, _ = self._run(NEW, actor=ADMIN)
        assert send.called and f"Added from {NEW}, a network that they did not use before" in send.call_args[0][1]

    def test_admin_from_a_country_new_to_the_user_but_not_to_the_admin_is_not_high(self):
        # The Entra record has the admin's IP: compare it with the admin's countries, not the user's.
        with patch("function_app.geo_monitor.is_unusual", side_effect=lambda t, who, cc, now: who == USER) as unusual:
            send, rows = self._run(HOME_NEW_ADDR, actor=ADMIN)
        assert {c.args[1] for c in unusual.call_args_list} == {ADMIN}
        assert not (send.called and send.call_args[0][0]["severity"] == "high")

    def test_admin_named_by_object_id_only_is_another_person(self):
        oid = "f0000000-0000-4000-8000-0000000000bb"
        finding = {"type": "mfa_change", "user": USER, "actor": oid,
                   "event": {"Operation": cd.METHOD_ADDED}}
        assert fa._accounts(finding) == (USER, oid, True)     # no sign-ins of that ID: alerts (fails open)

    def test_admin_after_an_alert_of_the_admin_is_high(self):
        send, _ = self._run(HOME_NEW_ADDR, actor=ADMIN, prior="session_reuse", prior_user=ADMIN)
        assert send.called and send.call_args[0][0]["severity"] == "high"

    def test_ipv6_record_of_a_user_with_only_ipv4_networks_uses_the_sign_ins_before_it(self):
        # signin_networks cannot compare an IPv6 address with IPv4 networks (a dual-stack
        # connection). That is not the learning period: the sign-ins in the hour before decide.
        now = datetime.now(timezone.utc)
        added = now - timedelta(minutes=60)
        geo, jt = FakeTable(), FakeTable()
        sn.record(geo, [signin(HOME, now - timedelta(days=30))], now - timedelta(days=30))
        sn.record(geo, [signin(NEW, added - timedelta(minutes=5))], now)
        v6 = "2a02:ffc0::1"
        with patch("geo_monitor.table_client", return_value=geo), \
                patch("journal.table_client", return_value=jt), \
                patch("function_app.check_ips_batch", side_effect=lambda ips, *a, **k: {i: CLEAN for i in ips}), \
                patch("function_app.send_compromise_alert", return_value=True) as send:
            fa._run_compromise_check(FakeTable(), None, set(), ea.to_records(passkey(added, v6)))
        assert send.called and f"from {NEW}, a network that the user did not use before" in send.call_args[0][1]

    def test_record_without_ip_uses_the_sign_ins_before_it(self):
        now = datetime.now(timezone.utc)
        added = now - timedelta(minutes=60)
        geo, jt = FakeTable(), FakeTable()
        sn.record(geo, [signin(HOME, now - timedelta(days=30))], now - timedelta(days=30))
        sn.record(geo, [signin(NEW, added - timedelta(minutes=5))], now)
        records = ea.to_records(passkey(added, ""))
        with patch("geo_monitor.table_client", return_value=geo), \
                patch("journal.table_client", return_value=jt), \
                patch("function_app.check_ips_batch", return_value={}), \
                patch("function_app.send_compromise_alert", return_value=True) as send:
            fa._run_compromise_check(FakeTable(), None, set(), records)
        assert send.called and f"from {NEW}, a network that the user did not use before" in send.call_args[0][1]


@pytest.fixture
def settled():
    with patch("function_app._settled", return_value=True):
        yield
