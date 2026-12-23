# detection-engineering

[![Validate](https://github.com/0xctnc/detection-engineering/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/0xctnc/detection-engineering/actions/workflows/validate.yml)

Public detection-engineering library with high-signal Sigma rules for cloud identity, AWS control-plane activity, and Windows and Linux endpoint telemetry, synthetic fixtures, KQL/SPL conversions, and ATT&CK coverage.

## Layout

```
rules/                  Sigma YAML rules
tests/fixtures/         Synthetic true-positive and near-miss JSON events
tests/test_sigma_rules.py
scripts/convert_rules.py
scripts/check_spl.py
scripts/generate_coverage.py
conversions/kql/        Microsoft Sentinel KQL
conversions/spl/        Splunk SPL
snapshots/              Committed generated SPL snapshot
coverage/               Generated ATT&CK coverage JSON
```

## Validate locally

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
yamllint .
pytest -v
python scripts/generate_coverage.py --check
python scripts/convert_rules.py --check
python scripts/check_spl.py --check
```

Regenerate derived artifacts after editing rules:

```bash
python scripts/convert_rules.py
python scripts/check_spl.py --update-snapshot
python scripts/generate_coverage.py
```

`scripts/check_spl.py --check` regenerates SPL with the pinned backend, compares it to `snapshots/spl-manifest.json`, and evaluates each committed query against the synthetic true-positive and near-miss fixtures. Snapshot updates are explicit and are not performed by `scripts/convert_rules.py`.

## ATT&CK coverage

<!-- ATT&CK-COVERAGE:START -->
| Rule | Tactics | Techniques |
| --- | --- | --- |
| `rules/cloud/aws_cloudtrail/aws_cloudtrail_logging_tampering.yml` | defense_evasion | t1562.008 |
| `rules/cloud/aws_cloudtrail/aws_ebs_snapshot_ami_share.yml` | exfiltration | t1537 |
| `rules/cloud/aws_cloudtrail/aws_iam_access_key_created.yml` | persistence | t1098.001 |
| `rules/cloud/aws_cloudtrail/aws_ssm_port_forwarding_or_instance_connect.yml` | lateral_movement | t1021.008 |
| `rules/cloud/entra_id/entra_high_priv_oauth_consent.yml` | credential_access | t1528 |
| `rules/cloud/entra_id/entra_oauth_app_credential_added.yml` | persistence | t1098.001 |
| `rules/cloud/entra_id/entra_password_spray_legacy_auth.yml` | credential_access, initial_access | t1078.004, t1110.003 |
| `rules/linux/process_creation/linux_curl_wget_pipe_shell.yml` | execution | t1059.004 |
| `rules/linux/process_creation/linux_ssh_reverse_tunnel_or_tunnel_utility.yml` | command_and_control | t1572 |
| `rules/linux/process_creation/linux_sudoers_modification.yml` | privilege_escalation | t1548.003 |
| `rules/windows/process_creation/lsass_dump_lolbin.yml` | credential_access | t1003.001 |
| `rules/windows/process_creation/powershell_encoded_command_download_cradle.yml` | execution | t1059.001 |
| `rules/windows/process_creation/schtasks_suspicious_task_creation.yml` | persistence | t1053.005 |
| `rules/windows/process_creation/windows_archive_user_data_collection.yml` | collection | t1560.001 |
| `rules/windows/process_creation/windows_domain_group_or_trust_discovery.yml` | discovery | t1069.002, t1482 |
| `rules/windows/process_creation/windows_shadow_copy_recovery_inhibit.yml` | impact | t1490 |

16 public rules; 17 techniques; 12 tactics.
<!-- ATT&CK-COVERAGE:END -->

## Notes

Rules are written from public MITRE ATT&CK technique pages and vendor telemetry documentation. Fixtures use RFC 5737 documentation addresses and placeholder identities only. pySigma 1.5.1 is pinned because pySigma-backend-kusto 1.0.1 requires the 1.x line and no released Kusto backend supports pySigma 2; the Splunk backend is pinned to the latest release that supports that line. Dependabot PR #2 cannot land until a Kusto backend that declares pySigma 2 support is released.
