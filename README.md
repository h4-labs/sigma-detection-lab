# detection-engineering-lab

Windows Sigma detection rules validated with `sigma-cli` (`pySigma 2.4.0` + `pySigma-validators-sigmahq 0.30.0`), compiled to Microsoft Sentinel KQL via `sigma convert -t kusto`, and tested against 10 real Windows `.evtx` attack captures (1,010 events) from [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

## Verified EVTX Corpus & Detections

Third-party `.evtx` binaries are downloaded locally into `data/evtx/` (gitignored) and verified against SHA-256 checksums in [scripts/evtx_manifest.json](scripts/evtx_manifest.json).

| EVTX Sample | Real Events | Sigma Rule | Matched `EventRecordID` |
| :--- | :---: | :--- | :--- |
| `CA_DCSync_4662.evtx` | 3 | [win_security_dcsync_replication.yml](rules/sigma/windows/win_security_dcsync_replication.yml) | `202791`, `202792`, `202793` |
| `CA_hashdump_4663_4656_lsass_access.evtx` | 2 | [win_security_lsass_handle_access.yml](rules/sigma/windows/win_security_lsass_handle_access.yml) | `314461`, `314462` |
| `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | 6 | [proc_access_win_lsass_memdump_access.yml](rules/sigma/windows/proc_access_win_lsass_memdump_access.yml) | `20013` |
| `DE_1102_security_log_cleared.evtx` | 112 | [win_security_audit_log_cleared.yml](rules/sigma/windows/win_security_audit_log_cleared.yml) | `452811` (0 FP on 110 reg `4663` events) |
| `DE_104_system_log_cleared.evtx` | 1 | [win_system_eventlog_cleared.yml](rules/sigma/windows/win_system_eventlog_cleared.yml) | `27736` |
| `DE_Powershell_CLM_Disabled_Sysmon_12.evtx` | 1 | [registry_delete_win_powershell_clm_disabled.yml](rules/sigma/windows/registry_delete_win_powershell_clm_disabled.yml) | `18527` |
| `exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx` | 8 | [proc_creation_win_rundll32_mshta_execution.yml](rules/sigma/windows/proc_creation_win_rundll32_mshta_execution.yml), [proc_creation_win_schtasks_lolbin_persistence.yml](rules/sigma/windows/proc_creation_win_schtasks_lolbin_persistence.yml) | `4126`, `4127`, `4129` |
| `LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` | 6 | [win_security_pth_logon_type9_seclogo.yml](rules/sigma/windows/win_security_pth_logon_type9_seclogo.yml), [win_security_audit_log_cleared.yml](rules/sigma/windows/win_security_audit_log_cleared.yml) | `432903`, `432901` |
| `LM_5145_Remote_FileCopy.evtx` | 869 | [win_security_smb_admin_share_drop.yml](rules/sigma/windows/win_security_smb_admin_share_drop.yml) | `438297`, `438298`, `438332`, `438333` (0 FP on 865 non-write records) |
| `Network_Service_Guest_added_to_admins_4732.evtx` | 2 | [win_security_local_admin_group_add.yml](rules/sigma/windows/win_security_local_admin_group_add.yml) | `191029`, `191030` |

Cross-checked with `hayabusa v4.5.1` (4,691 rules): Hayabusa flagged 257/1,010 events (904 total alerts including 853 informational `NetShare File Access` alerts on `5145`); the tuned rules in `rules/sigma/windows/` isolated the 20 targeted attack events with zero background false positives across all 1,010 events.

## Reproduction

Prerequisites: Python 3.10+ (`python-evtx`), `sigma-cli` (`pySigma`, `pySigma-validators-sigmahq`, `pySigma-backend-kusto`, `pySigma-pipeline-azuremonitor`), and `sigmarun` (`v0.3.0`).

```bash
make all
```

Observed output (`2026-12-08`):

```text
Converted 10 EVTX files (1010 total events)
sigma check --fail-on-error --fail-on-issues rules/sigma/windows
=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
Validated 11 Sigma rule(s), 0 error(s)
[PASS] Verified SHA-256 checksums of all 10 EVTX-ATTACK-SAMPLES files
[PASS] official sigma check: 0 errors, 0 issues across 11 rules
[PASS] KQL parity: 11/11 compiled .kql queries present
[PASS] sigmarun hunt: 20 exact hits across 11 rules x 1010 real Windows events (0 background FPs)
```

See [TUNING-NOTES.md](TUNING-NOTES.md) for field-mapping and false-positive tuning details.

## Limitations

- The 10 captures total 1,010 events; while `LM_5145_Remote_FileCopy.evtx` (869 events) and `DE_1102_security_log_cleared.evtx` (112 events) provide real background noise, production enterprise tuning requires testing against multi-day host baselines (e.g., SCCM/software deployment traffic on `C$`/`ADMIN$`).
- KQL queries under [rules/kql/windows/](rules/kql/windows/) are compiled directly by `sigma convert` using [pipelines/sentinel_tables.yml](pipelines/sentinel_tables.yml) + `azure_monitor` and have not been executed against a live Microsoft Sentinel workspace.

## License

Apache License 2.0. See [LICENSE](LICENSE).
