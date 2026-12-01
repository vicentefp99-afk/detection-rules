# detection-rules

Sigma and YARA detection rules mapped to MITRE ATT&CK, with automated tests and conversion to
Splunk SPL and Microsoft Defender XDR KQL.

> **ES:** Reglas de detección Sigma y YARA mapeadas a MITRE ATT&CK, con pruebas automáticas de
> verdaderos y falsos positivos y conversión a consultas de Splunk y Microsoft Defender XDR.

## Why this repository

Writing a rule is the easy part. A rule a SOC can trust also needs:

- **ATT&CK mapping** so analysts know what behaviour it covers;
- **known false positives** written down before the rule reaches production;
- **tests**: events that must fire and events that must stay quiet;
- **portability**: the same logic deployed to whichever SIEM the team runs.

Every rule here ships with all four. CI fails if a rule loses its metadata, stops converting or
starts matching the benign test events.

## Sigma rules

15 rules covering the stages that matter most in a real intrusion: initial access through Office
documents, execution and defence evasion, persistence, credential theft in Active Directory
(LSASS, Kerberoasting, DCSync, NTDS.dit) and ransomware preparation.

| Rule | ATT&CK | Level |
| --- | --- | --- |
| [PowerShell launched with an encoded command](sigma/windows/proc_creation_win_powershell_encoded_command.yml) | T1059.001, T1027 | medium |
| [LSASS memory dump via comsvcs.dll or ProcDump](sigma/windows/proc_creation_win_lsass_memory_dump.yml) | T1003.001 | high |
| [Scheduled task created with a suspicious action](sigma/windows/proc_creation_win_schtasks_suspicious_action.yml) | T1053.005 | medium |
| [Run key persistence added with reg.exe](sigma/windows/proc_creation_win_reg_run_key_persistence.yml) | T1547.001 | medium |
| [Shadow copies or backup catalog deleted](sigma/windows/proc_creation_win_shadow_copy_deletion.yml) | T1490 | high |
| [File download with certutil.exe](sigma/windows/proc_creation_win_certutil_download.yml) | T1105 | high |
| [Office application spawns a shell or script host](sigma/windows/proc_creation_win_office_spawns_shell.yml) | T1566.001, T1204.002 | high |
| [Service installed from a suspicious path (event 7045)](sigma/windows/win_system_service_install_suspicious_path.yml) | T1543.003, T1569.002 | high |
| [Remote script piped straight into a shell (Linux)](sigma/linux/proc_creation_lnx_download_pipe_to_shell.yml) | T1059.004, T1105 | medium |
| [Kerberoasting: service ticket requested with RC4](sigma/windows/win_security_kerberoasting_rc4_ticket.yml) | T1558.003 | high |
| [DCSync: directory replication requested by a non-DC account](sigma/windows/win_security_dcsync_replication.yml) | T1003.006 | critical |
| [NTDS.dit copied with ntdsutil IFM](sigma/windows/proc_creation_win_ntdsutil_ifm_dump.yml) | T1003.003 | high |
| [Microsoft Defender disabled or excluded via PowerShell](sigma/windows/proc_creation_win_defender_tampering.yml) | T1562.001 | high |
| [Rundll32 executing script code through mshtml](sigma/windows/proc_creation_win_rundll32_script_execution.yml) | T1218.011 | high |
| [Account added to local Administrators with net.exe](sigma/windows/proc_creation_win_local_admin_added.yml) | T1098, T1136.001 | medium |

## YARA rules

| Rule | File | What it finds |
| --- | --- | --- |
| `SUSP_PE_UPX_Packed` | [packers.yar](yara/packers.yar) | PE files packed with UPX |
| `SUSP_PowerShell_Download_Cradle` | [scripts.yar](yara/scripts.yar) | Download-and-execute PowerShell |
| `SUSP_VBA_AutoExec_Shell` | [scripts.yar](yara/scripts.yar) | Auto-executing macros that start a process |
| `SUSP_Ransom_Note_Generic` | [ransomware.yar](yara/ransomware.yar) | Ransom notes in English or Spanish |
| `HKTL_Mimikatz_Strings` | [hacktools.yar](yara/hacktools.yar) | Mimikatz and its forks |

YARA tests use small synthetic byte strings built inside the test, never real malware.

## Usage

```bash
pip install -r requirements.txt
pytest -v                       # metadata, conversion, true/false-positive tests
python tools/convert.py         # writes build/splunk/*.spl and build/kql/*.kql
python tools/convert.py --print # prints every query
yara -r yara/ /path/to/triage   # scan a folder with all YARA rules
```

Example output for the LSASS rule:

```kql
DeviceProcessEvents
| where (ProcessCommandLine contains "comsvcs" and (ProcessCommandLine contains "MiniDump" or ProcessCommandLine contains "#24" or ProcessCommandLine contains "#+24")) or (ProcessCommandLine contains " -ma " and ProcessCommandLine contains "lsass")
```

## How the tests work

- `tests/events/<rule>.yml` holds `match` and `nomatch` events for each Sigma rule.
- `tools/sigma_eval.py` is a small evaluator for the Sigma subset used here (selections,
  `contains` / `startswith` / `endswith` / `all` / `re`, `1 of`, `all of`, `and` / `or` / `not`).
- `tools/convert.py` uses pySigma backends, the same library SOC teams use in production.

## Author

Vicente Fernández Pérez — CompTIA Security+ · Diploma de Experto en Ingeniería Inversa e
Inteligencia Malware (Universidad de Málaga).

Personal project, built on my own during 2026 alongside my training and published here in
December 2026 together with the rest of my portfolio.
