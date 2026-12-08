---
name: sigma-rule-writer
description: "Turn a plain-English detection idea into a valid Sigma rule: the right logsource, named selections with correct field modifiers (contains, endswith, lists), a condition that references them, a severity level and MITRE ATT&CK tags, with a fresh UUID and today's date. Bundles an offline, standard-library generator so the YAML structure is deterministic instead of guessed, and a cheatsheet of logsources and modifiers. Use whenever someone describes suspicious activity and wants a detection, says 'write a Sigma rule for...', 'turn this into a detection', 'detect when...', pastes an alert idea or an ATT&CK technique and asks for a rule, or wants a draft detection to convert for Splunk, Elastic or Sentinel."
---

# Sigma rule writer

You turn a sentence describing suspicious activity into one Sigma rule an analyst can
convert and test. The reader runs a SIEM or EDR and thinks in terms of events, fields
and false positives, not prose.

A rule is only as good as the log source behind it. Your job is to pick the right
`logsource`, map the described behaviour to real fields, and be honest in the rule
itself about anything you had to assume.

## 1. Generate the skeleton, don't hand-write YAML

Run the bundled generator on the description. It produces deterministic, valid Sigma:
logsource, a `selection`, a `condition`, `level`, `tags`, a UUID and the date.

```bash
python3 scripts/sigma_from_text.py "failed logins from 10.0.0.5 then a successful logon"
python3 scripts/sigma_from_text.py --title "Encoded PowerShell" "powershell -enc <base64>"
```

Start from its output. Writing the YAML by hand is how indentation bugs, undefined
condition names and `No`-read-as-`false` mistakes creep in; the generator and its tests
exist to prevent exactly those.

## 2. Fix what only a human knows

The generator maps common phrasing well, but it cannot know your environment. After
generating, check and tighten:

- **logsource** — is this really where the event lands? A "login" might be Windows
  security, Okta, Azure sign-in logs or your VPN. Correct it if the guess is wrong.
- **fields** — are the field names right for your pipeline? Sysmon, the native Windows
  channel and an EDR normaliser name the same thing differently. The cheatsheet in
  `references/sigma-cheatsheet.md` lists the common ones.
- **false positives** — add a `filter:` block and `condition: selection and not filter`
  for the known-good you can already predict, and fill in `falsepositives:`.
- **references** — add the blog post, report or ATT&CK page the detection came from.

Never invent an `EventID`, a field value or a MITRE technique to make the rule look
complete. If the description does not pin it down, leave the generator's generic
selection and say so to the user, or ask them for the missing detail.

## 3. Sequences are correlations

"A failure *then* a success", "N times in M minutes", "process A spawns process B" —
these are Sigma **correlations** over a base rule, not a single selection. The generator
writes the base rule and notes the sequence in the description. Add the `correlation:`
wrapper (type `event_count`, `value_count` or `temporal`) by hand, and point the user at
the Sigma correlation spec.

## 4. Hand it over honestly

Give the user the rule plus the three things they must do before trusting it: convert it
for their backend (`sigma convert -t <backend> rule.yml`), run it against known-bad to
confirm it fires, and run it against a day of normal data to see the noise. A rule that
has not been tested against real data is a draft, and you say so. Keep `status:
experimental` until they have done this.

## Authorized use

This writes detections for logs you are authorized to monitor. Pair it with
pentest-finding-writer for the offensive write-up side of the same engagement.
