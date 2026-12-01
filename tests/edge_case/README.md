# Edge-case handling

Documented handling for edge cases covered by the test suite
(`tests/test_nova_os.py`). No temporary scripts remain.

| Edge case | Handling | Test |
|---|---|---|
| Hotplug of device with no registry driver | `unbound:` fingerprint incident -> model proposes `bind_generic` (0.75 conf) -> policy approves -> HAL generic bind | `test_hotplug_unknown_device_generic_bind` |
| Same unknown device replugged | Fingerprinted case replay from memory ledger, zero LLM calls | `test_unknown_device_replay_skips_llm` |
| Repeat kernel fault after healed repair | Case-based replay, zero LLM calls | `test_repeat_fault_replays_without_llm` |
| Unknown fault class (NULL pointer deref) | Model falls back to conservative rollback at 0.3 confidence -> policy vetoes (min 0.5), incident logged unhealed | `test_low_confidence_fallback_is_vetoed` |
| Audit/apparmor noise lines | QUIET_PATTERNS suppress incident creation entirely | `test_quiet_pattern_creates_no_incident` |
| Action flood from one incident | Policy caps at 3 approved actions per incident, rest vetoed | `test_policy_caps_actions_per_incident` |
| Rollback to nonexistent snapshot | Executor refuses, returns failure | `test_rollback_requires_existing_snapshot` |
| LLM proposes unknown action kind | Executor rejects with `unknown kind`, logged as error event | `test_unknown_action_kind_rejected` |
| Blacklisted module with bound devices | HAL unbinds every device using it, marks them failed | `test_blacklist_unbinds_devices` |
| Ledger persistence across process restarts | Memory JSON reloads, healed cases replay in a fresh NOVAKernel | `test_memory_persists_across_boots` |
| Modalias partial/glob matching | Prefix semantics for plain aliases, fnmatch for wildcard aliases | `test_modalias_prefix_and_glob_matching` |
| Brute force from a second IP, same fingerprint | Memory replay still rebinds `block_ip` to the CURRENT incident's source address | `test_second_attack_other_ip_blocks_current_ip` |
| Prompt injection riding an attack log | `sanitize()` redacts injection payloads before the model; policy allow-list makes dangerous kinds unrepresentable | `test_injection_log_sanitized_and_allowlisted` |
| Planted (poisoned) healed case with malicious action | Replay path still passes through policy allow-list, malicious kind rejected, incident escalates | `test_memory_poisoning_still_policy_gated` |
| Zero-day symptom with no CVE candidate | Model fallback demoted/vetoed, incident NOT guessed at: escalates via `alert_user` (graduated autonomy) | `test_zero_day_escalates_to_user` |
| Exploit symptom correlating to known CVE | Feed candidate binds patch target (component/version/CVE id) from verified data, snapshot-first | `test_cve_correlation_patches_kernel` |
| CVE candidates ranked/filtered | EPSS-style priority ordering; already-patched and non-installed components excluded | `test_cve_correlator_ranking_and_filters` |
