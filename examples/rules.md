# Example rules

Each block below is the exact output of `sigma_from_text.py` for the matching line in [`ideas.txt`](ideas.txt). The `id` is a fresh UUID on every run, so yours will differ.

## `failed logins from 10.0.0.5 then a successful logon for the same user`

```yaml
title: Failed logins from 10.0.0.5 then a successful logon for the same user
id: 1d9961de-7f96-4210-b6dd-9eaf64116e8f
status: experimental
description: 'failed logins from 10.0.0.5 then a successful logon for the same user [Describes a sequence of events. This rule matches the primary event; chain it with a Sigma correlation rule for the full sequence.]'
author: sigma-rule-writer
date: 2026-12-07
logsource:
    product: windows
    service: security
detection:
    selection:
        SourceIp: 10.0.0.5
    condition: selection
level: medium
tags:
    - attack.credential_access
    - attack.t1110
```

## `powershell launched with an encoded command (-enc)`

```yaml
title: Powershell launched with an encoded command (-enc)
id: bb071288-6d5d-438a-8ddc-8ab5afa32a27
status: experimental
description: powershell launched with an encoded command (-enc)
author: sigma-rule-writer
date: 2026-12-07
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: -enc
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1059.001
```

## `beacon.exe makes an outbound connection to evil.example on port 443`

```yaml
title: Beacon.exe makes an outbound connection to evil.example on port 443
id: 4457e424-3e30-4920-b439-774676d2a298
status: experimental
description: beacon.exe makes an outbound connection to evil.example on port 443
author: sigma-rule-writer
date: 2026-12-07
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        Image|endswith: \beacon.exe
        DestinationHostname|endswith: evil.example
        DestinationPort: 443
    condition: selection
level: medium
tags:
    - attack.command_and_control
    - attack.t1071.004
```

## `a new Run key is added under HKCU pointing at an exe in the temp folder`

```yaml
title: A new Run key is added under HKCU pointing at an exe in the temp folder
id: 39627184-7a9d-4e4f-b710-5f7b6ab72ac5
status: experimental
description: 'a new Run key is added under HKCU pointing at an exe in the temp folder [No specific field could be inferred, so a keyword selection was used. Replace it with real fields for your log source.]'
author: sigma-rule-writer
date: 2026-12-07
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        keywords:
            - added
            - under
            - HKCU
            - pointing
            - temp
    condition: selection
level: medium
tags:
    - attack.persistence
    - attack.t1547.001
```

## `aws cloudtrail ConsoleLogin without MFA`

```yaml
title: Aws cloudtrail ConsoleLogin without MFA
id: e796afc9-4d8c-4673-af33-746aef2b8b52
status: experimental
description: aws cloudtrail ConsoleLogin without MFA
author: sigma-rule-writer
date: 2026-12-07
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventName: ConsoleLogin
        additionalEventData.MFAUsed: 'No'
    condition: selection
level: medium
tags:
    - attack.initial_access
    - attack.t1078
```

