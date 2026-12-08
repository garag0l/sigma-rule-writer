import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import sigma_from_text as s  # noqa: E402

UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def sel(rule):
    return rule["detection"]["selection"]


class Logsource(unittest.TestCase):
    def test_failed_login_is_windows_security(self):
        ls = s.parse("many failed logins for one account")["logsource"]
        self.assertEqual(ls, {"product": "windows", "service": "security"})

    def test_powershell_is_process_creation(self):
        ls = s.parse("powershell spawning cmd")["logsource"]
        self.assertEqual(ls.get("category"), "process_creation")
        self.assertEqual(ls.get("product"), "windows")

    def test_cloudtrail(self):
        self.assertEqual(s.parse("cloudtrail ConsoleLogin event")["logsource"],
                         {"product": "aws", "service": "cloudtrail"})

    def test_dns_query(self):
        self.assertEqual(s.parse("dns query to a new domain")["logsource"].get("category"), "dns_query")

    def test_registry(self):
        self.assertEqual(s.parse("a new run key under HKLM")["logsource"].get("category"), "registry_set")

    def test_network_connection(self):
        self.assertEqual(s.parse("outbound network connection to a host")["logsource"].get("category"),
                         "network_connection")

    def test_linux_default(self):
        self.assertEqual(s.parse("bash spawned from /bin/sh")["logsource"].get("product"), "linux")


class Fields(unittest.TestCase):
    def test_eventid_from_bare_number(self):
        self.assertEqual(sel(s.parse("event 4625 repeated"))["EventID"], 4625)

    def test_eventid_from_phrase(self):
        self.assertEqual(sel(s.parse("look for EventID: 4688"))["EventID"], 4688)

    def test_exe_becomes_image_endswith(self):
        self.assertEqual(sel(s.parse("mimi.exe runs"))["Image|endswith"], "\\mimi.exe")

    def test_source_ip_when_from(self):
        self.assertEqual(sel(s.parse("logins from 10.1.2.3")).get("SourceIp"), "10.1.2.3")

    def test_destination_ip_when_to(self):
        self.assertEqual(sel(s.parse("beacon to 10.1.2.3")).get("DestinationIp"), "10.1.2.3")

    def test_domain_endswith(self):
        r = s.parse("connects to evil.example")
        self.assertIn(sel(r).get("DestinationHostname|endswith"), ("evil.example",))

    def test_dns_domain_goes_to_queryname(self):
        self.assertEqual(sel(s.parse("dns query resolved bad.example.com")).get("QueryName|endswith"),
                         "bad.example.com")

    def test_port(self):
        self.assertEqual(sel(s.parse("traffic to a host on port 4444"))["DestinationPort"], 4444)

    def test_quoted_commandline(self):
        self.assertEqual(sel(s.parse('process runs "whoami /all"'))["CommandLine|contains"], "whoami /all")

    def test_encoded_powershell(self):
        self.assertEqual(sel(s.parse("powershell -enc gibberish"))["CommandLine|contains"], "-enc")

    def test_cloudtrail_mfa(self):
        r = sel(s.parse("cloudtrail ConsoleLogin without MFA"))
        self.assertEqual(r["eventName"], "ConsoleLogin")
        self.assertEqual(r["additionalEventData.MFAUsed"], "No")

    def test_unstructured_gets_keyword_fallback(self):
        r = s.parse("weird stuff with no fields")
        self.assertIn("keywords", sel(r))
        self.assertIn("No specific field", r["description"])


class Meta(unittest.TestCase):
    def test_uuid_is_v4(self):
        self.assertTrue(UUID4.match(s.parse("anything")["id"]))

    def test_unique_ids(self):
        self.assertNotEqual(s.parse("x")["id"], s.parse("x")["id"])

    def test_title_override(self):
        self.assertEqual(s.parse("whatever", title="My Title")["title"], "My Title")

    def test_level_critical_for_lsass(self):
        self.assertEqual(s.parse("dumping lsass memory")["level"], "critical")

    def test_level_low_for_recon(self):
        self.assertEqual(s.parse("whoami recon command")["level"], "low")

    def test_sequence_note(self):
        self.assertIn("correlation", s.parse("a failure then a success")["description"].lower())

    def test_tags_for_brute_force(self):
        self.assertIn("attack.t1110", s.parse("brute force of passwords")["tags"])


class Yaml(unittest.TestCase):
    """Validate the emitted YAML with a stdlib structural check (no pyyaml needed)."""

    def round_fields(self, text):
        return s.to_yaml(s.parse(text))

    def test_condition_references_a_defined_selection(self):
        for text in ["failed logins from 10.0.0.5", "powershell -enc x", "no fields here"]:
            rule = s.parse(text)
            cond = rule["detection"]["condition"]
            names = [k for k in rule["detection"] if k != "condition"]
            tokens = [t for t in re.split(r"[()\s]+", cond)
                      if t and t not in ("and", "or", "not", "1", "of", "all", "them")]
            for tok in tokens:
                self.assertIn(tok, names, f"condition token {tok!r} not defined for: {text}")

    def test_required_keys_present_in_yaml(self):
        y = self.round_fields("powershell with encoded command from 10.0.0.9")
        for key in ("title:", "id:", "status:", "logsource:", "detection:", "condition:", "level:"):
            self.assertIn(key, y)

    def test_indentation_is_spaces_only(self):
        y = self.round_fields("mimikatz against lsass on dc01")
        self.assertNotIn("\t", y)

    def test_special_values_are_quoted(self):
        # "No" must be quoted so YAML does not read it as boolean false.
        y = self.round_fields("cloudtrail ConsoleLogin without MFA")
        self.assertIn("MFAUsed: 'No'", y)


if __name__ == "__main__":
    unittest.main()
