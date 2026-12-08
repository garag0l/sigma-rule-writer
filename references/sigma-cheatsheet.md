# Sigma quick reference

Sigma is a vendor-neutral format for detection rules. One YAML file describes what to
look for; a converter (`sigma` CLI, `pySigma`, or a SIEM's own importer) turns it into a
Splunk, Elastic, Sentinel, or other query. Spec: https://github.com/SigmaHQ/sigma-specification

This skill writes the rule. You still convert and test it against your own data.

## Required structure

```yaml
title: short, specific, human readable
id: a UUID (unique per rule, stable once published)
status: experimental | test | stable
description: what the rule catches and why
logsource:            # where to look
    product: windows  # and/or category: / service:
    service: security
detection:
    selection:        # one or more named blocks of field: value pairs
        EventID: 4625
    condition: selection
level: informational | low | medium | high | critical
tags:                 # optional, MITRE ATT&CK
    - attack.credential_access
    - attack.t1110
```

## logsource, by what you are watching

| You are watching | logsource |
|---|---|
| Windows failed/successful logons | `product: windows`, `service: security` |
| Process starts (EDR, Sysmon 1, 4688) | `category: process_creation`, `product: windows` |
| Outbound connections (Sysmon 3) | `category: network_connection`, `product: windows` |
| DNS lookups (Sysmon 22) | `category: dns_query`, `product: windows` |
| Registry writes (Sysmon 13) | `category: registry_set`, `product: windows` |
| File writes (Sysmon 11) | `category: file_event`, `product: windows` |
| AWS API activity | `product: aws`, `service: cloudtrail` |
| Linux process starts (auditd) | `category: process_creation`, `product: linux` |
| Proxy / web requests | `category: proxy` |

## Field modifiers you will use most

| Modifier | Means | Example |
|---|---|---|
| (none) | exact match | `EventID: 4625` |
| `\|contains` | substring | `CommandLine\|contains: -enc` |
| `\|endswith` | ends with | `Image\|endswith: \mimikatz.exe` |
| `\|startswith` | starts with | `CommandLine\|startswith: powershell` |
| `\|re` | regex | `CommandLine\|re: '-e(nc)? [A-Za-z0-9+/]{40,}'` |
| a list of values | OR within the field | see below |

```yaml
detection:
    selection:
        Image|endswith:
            - \powershell.exe
            - \pwsh.exe
    condition: selection
```

## Conditions

- `selection` — the one block matched.
- `selection and not filter` — matched, with known-good excluded (add a `filter:` block).
- `selection1 and selection2` — both.
- `1 of selection*` / `all of selection*` — any / every block whose name starts `selection`.

A detection that spans **two events over time** ("a failure *then* a success") is a
correlation, a newer Sigma feature with its own `correlation:` block over a base rule.
This skill writes the base rule and flags the sequence in the description; add the
correlation wrapper by hand.

## Before you ship a rule

1. Convert it: `sigma convert -t splunk rule.yml` (or your backend).
2. Run it over known-bad data — does it fire?
3. Run it over a day of normal data — how noisy is it? Add a `filter:` for the false positives.
4. Fill in `falsepositives:` and a real `references:` list.
5. Only move `status` to `test`, then `stable`, once it has earned it.
