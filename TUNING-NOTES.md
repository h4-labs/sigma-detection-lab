# Engineering & Tuning Notes (Real EVTX Corpus)

Notes recorded while authoring, validating, and running the 11 Sigma rules against 1,010 real Windows events parsed from `sbousseaden/EVTX-ATTACK-SAMPLES`.

## 1. Real Windows Event XML vs Textbook Assumptions

- **Zero-padded 32-bit hex masks (`AccessMask` / `GrantedAccess`):**
  - `CA_DCSync_4662.evtx` (RecordIDs `202791–202793`) logs `AccessMask` as `0x00000100`, not `0x100`.
  - `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` (RecordID `20013`, `ppldump.exe` -> `lsass.exe`) logs `GrantedAccess` as `0x001fffff`, not `0x1fffff`.
  - Matching with `|endswith` (`'100'`, `'1010'`, `'1410'`, `'1438'`, `'143a'`, `'fffff'`) handles both zero-padded and unpadded forwarder formats.
- **`<UserData>` vs `<EventData>` on Log Clearing (`104` / `1102`):**
  - Security `1102` (`DE_1102_security_log_cleared.evtx`, RecordID `452811`) and System `104` (`DE_104_system_log_cleared.evtx`, RecordID `27736`) store `SubjectUserName` / `SubjectDomainName` under `<UserData><LogFileCleared>` instead of `<EventData><Data Name="...">`. `scripts/evtx_to_jsonl.py` parses both blocks so metadata is preserved.
- **Kernel device paths in Security `4656` / `4663`:**
  - `CA_hashdump_4663_4656_lsass_access.evtx` (RecordIDs `314461`, `314462`) records `ObjectName` as `\Device\HarddiskVolume1\Windows\System32\lsass.exe`, not `C:\Windows\...`.

## 2. Background Noise Tuning in Real Captures

- **`LM_5145_Remote_FileCopy.evtx` (869 `EventID 5145` records):**
  - Matching `5145` on `\\*\C$` alone (as Hayabusa's informational `NetShare File Access` rule does) fires 853–869 alerts on directory listings (`\`, `desktop.ini`, `Users\account$\...`) and read-attributes checks (`AccessMask 0x00000080` on `SwDRM.dll`).
  - Filtering on `AccessList|contains: '%%4417'` (`WriteData`) plus executable/script extensions (`.exe`, `.dll`, `.bat`, `.ps1`, `.vbs`, `.hta`) isolates the 4 real remote drop records (`438297`, `438298` `malwr.exe`; `438332`, `438333` `Windows\Temp\setup.bat`).
- **`DE_1102_security_log_cleared.evtx` (110 background `EventID 4663` records):**
  - Contains 110 `4663` registry access records against `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy` and `...\Lsa`. Requiring `ObjectType: 'Process'` and `ObjectName|endswith: '\lsass.exe'` in `win_security_lsass_handle_access.yml` keeps `4663` noise at 0.

## 3. SigmaHQ Validator & `sigmarun v0.3.0` Findings

- Running `sigma check --fail-on-error --fail-on-issues` with `pySigma 2.4.0` + `pySigma-validators-sigmahq 0.30.0` flagged:
  - `status: experimental` required for new rules (`SigmahqStatusToHighIssue`).
  - `proc_creation_win_`, `proc_access_win_`, `registry_delete_win_` filename prefixes required for generic log sources (`SigmahqFilenamePrefixIssue`).
  - ATT&CK links forbidden in `references:` (`SigmahqMitreLinkIssue`).
  - Updated 2026 ATT&CK v18 tags (`attack.defense-impairment`, `attack.t1685.005`, `attack.stealth`) in `pySigma 2.4.0`.
- `sigmarun` was extended to `v0.3.0` to support `|windash` (needed for `schtasks.exe /Create`), `|cased`, `|exists`, and Windows `logsource` category/channel gating (preventing `process_creation` rules from firing on Sysmon EID `5` `ProcessTerminate` events in `DE_BYOV_Zam64`).
- `pipelines/sentinel_tables.yml` maps `process_access -> Sysmon`, `service: system -> Event`, and `Provider -> Source` so `sigma convert -t kusto -p pipelines/sentinel_tables.yml -p azure_monitor` compiles all 11 rules without `--skip-unsupported`.
