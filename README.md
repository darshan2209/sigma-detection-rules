# Sigma Detection Rule Pack with a Test Corpus

A small pack of 12 Sigma rules for Windows logs, organised by MITRE ATT&CK
tactic, plus a sample event corpus and a Python replay tool that checks each
rule against its samples.

The rules are written against Sysmon and native Windows event fields
(process creation, Sysmon Event ID 10 ProcessAccess, Security Event IDs
4624 and 1102, System Event ID 7045). Every rule is at `status: test`,
which in Sigma terms means it has sample-based tests here but has not been
tuned against production log volume.

## Rules

| Rule file | Technique | Log source | Level |
|---|---|---|---|
| `win_mimikatz_execution.yml` | T1003.001 LSASS Memory | Sysmon process creation (Event ID 1) | high |
| `win_lsass_access_sysmon10.yml` | T1003.001 LSASS Memory | Sysmon ProcessAccess (Event ID 10) | high |
| `win_pass_the_hash_logon_4624.yml` | T1550.002 Pass the Hash | Windows Security (Event ID 4624) | medium |
| `win_powershell_encoded_command.yml` | T1059.001 PowerShell | Sysmon process creation (Event ID 1) | medium |
| `win_rundll32_suspicious.yml` | T1218.011 Rundll32 | Sysmon process creation (Event ID 1) | medium |
| `win_schtasks_creation.yml` | T1053.005 Scheduled Task | Sysmon process creation (Event ID 1) | medium |
| `win_service_install_suspicious_path_7045.yml` | T1543.003 Windows Service | Windows System (Event ID 7045) | high |
| `win_security_log_cleared_1102.yml` | T1070.001 Clear Windows Event Logs | Windows Security (Event ID 1102) | high |
| `win_certutil_download.yml` | T1105 Ingress Tool Transfer | Sysmon process creation (Event ID 1) | medium |
| `win_reg_add_run_key.yml` | T1547.001 Run Keys / Startup Folder | Sysmon process creation (Event ID 1) | medium |
| `win_whoami_sensitive_discovery.yml` | T1033 System Owner/User Discovery | Sysmon process creation (Event ID 1) | low |
| `win_vssadmin_delete_shadows.yml` | T1490 Inhibit System Recovery | Sysmon process creation (Event ID 1) | high |

Rules live under `rules/windows/<tactic>/`. Samples live under
`samples/<rule file stem>/attack.jsonl` and `benign.jsonl`, one JSON event
per line, using the same field names the rules match on.

## Run the replay

```bash
pip install -r requirements.txt
python3 tools/replay.py
```

This prints one row per rule: how many attack samples fired, how many
benign samples fired (false positives), and a PASS/FAIL verdict. The exit
code is 0 only if every attack sample fires and no benign sample does.

## Run the tests

```bash
python3 -m pytest -q
```

The suite checks that every rule parses as YAML, has the required Sigma
fields, a valid UUID, a valid `attack.tXXXX` technique tag that agrees with
its ATT&CK reference URL, unique ids and titles, and that selections named
in a rule are actually used in its condition. The replay tests assert that
attack samples fire and benign samples do not.

## Optional: validate and convert with sigma-cli

The replay tool is not a substitute for the real Sigma toolchain. If you
have [sigma-cli](https://github.com/SigmaHQ/sigma-cli) installed, you can
validate and convert the rules with pySigma, for example:

```bash
pip install sigma-cli
sigma check rules/
sigma convert -t lucene -p sysmon rules/windows/credential_access  # example target only
```

Availability of targets and pipelines depends on the plugins you install;
the commands above are not run by this repository's tests.

## Limitations

- The replay tool implements a **subset** of Sigma semantics for replay
  purposes: `contains` / `endswith` / `startswith` / exact field matching,
  lists as OR, fields in a selection as AND, and conditions built from
  `and` / `or` / `not`, parentheses and `1 of` / `all of`. It is not a full
  Sigma backend. It does not implement pipes, aggregations, correlations,
  field mappings, log-source routing, `|re` or other value modifiers, or
  conversion to any SIEM query language.
- String matching in the replay tool is case-insensitive and works on flat
  JSON events only. Real Sysmon and Windows Event Log data needs field
  mapping for whichever platform ingests it.
- The sample corpus is small and hand-written: 1 to 2 attack and 1 to 2
  benign events per rule. Passing the corpus shows the rule logic matches
  the intended examples. It says nothing about detection coverage or false
  positive rates on real log volume, and no such rates are claimed here.
- Rules at `status: test` need tuning before production use. Known noisy
  areas are called out in each rule's `falsepositives` list, for example
  legitimate service installs (7045), `runas /netonly` logons (4624
  Type 9) and administrator use of `schtasks`, `whoami` and `vssadmin`.
- ATT&CK technique names and numbering follow the reference URL in each
  rule at the time it was written and may be renamed by MITRE later.

## Layout

```
rules/windows/<tactic>/*.yml   the Sigma rules
samples/<rule>/*.jsonl         attack and benign sample events per rule
tools/replay.py                subset Sigma matcher and replay runner
tests/                         pytest: rule validation + replay tests
requirements.txt               PyYAML and pytest (everything else is stdlib)
```

## Licence

MIT, see `LICENSE`.
