# Supervised observations

Run `python -m home_perimeter replay` to exercise the synthetic baseline, findings and confirmation sequence. Use `python -m unittest discover -s tests -v` for the full regression suite.

The first host pilot imports supervised evidence in a manual run. Use one owner-only directory for the policy and observations, with mode `0700`, and files with mode `0600`. Write the import as a new file in the same directory, then rename it into place. Keep raw observations, private state and policy data outside the checkout. The importer accepts regular files directly and rejects a symlink, hard link or named pipe in place of an input file.

```sh
python -m home_perimeter analyze \
  --policy "$PERIMETER_PRIVATE/policy.json" \
  --input "$PERIMETER_PRIVATE/observation.json" \
  --state-dir "$PERIMETER_PRIVATE/state"
```

Exit status `0` means the requested sources had coverage, including runs with active findings. Status `3` means the run produced a report with coverage issues. Status `2` means the run failed to finish, and `75` means another writer held the state lock.

## Policy and evidence

The JSON policy has `version` set to `1` and four other fields.

| Field | Shape |
| --- | --- |
| `freshness_seconds` | A map with all six keys. Use `inventory`, `router`, `wan_ipv4`, `wan_ipv6`, `segments`, and `endpoint`. Each value is an integer from 30 to 604800 seconds, or `null` to disable that source deliberately. |
| `assets` | An array of objects containing `asset`, `subject`, and `zone`. The asset and subject are distinct owner-approved tokens. Zones are `trusted`, `guest`, `iot`, `matter`, or `unknown`. |
| `allow` | An array of exceptions with `source`, `check`, `scope`, and `subject`. Exceptions apply to exact subjects, scopes and sources for `unexpected_forward`, `ipv6_pinhole`, `wan_exposure`, and `segment_access`. |
| `settings` | An array of approved setting values with `check`, `scope`, `subject`, and `expected`. Checks are `dns_drift` and `config_drift`. Use nonsecret normalized values. |

The observation file has `version` set to `1` and a `sources` map keyed by source. A complete source declares `status` of `complete`, `attempted_at`, `observed_at` and `records`. An unsuccessful source declares only `status` and `attempted_at`. Its status is `auth_error`, `unavailable`, or `inconclusive`. Use UTC timestamps at whole-second resolution, such as `2026-01-01T00:00:00Z`. The source capture time must precede or equal its attempt time.

Each record has a `check`, a `scope` for the path or sensor, a `subject` for the specific target or identifier, and an `observed` value. Use a consistent combination of `scope` and `subject` for repeated observations of the same check. Identifiers are ASCII tokens of up to 96 characters using letters, digits and `_.:/@-`, and must start with a letter or digit. The importer limits each file to 512 KiB and each source to 256 records.

| Source | Checks and additional fields |
| --- | --- |
| `inventory` | `device` observes `present`, `absent`, or `unassessed` and includes `zone`. An optional `asset` is an owner-reviewed correlation for identity review when an identifier rotates. |
| `router` | `unexpected_forward` and `ipv6_pinhole` use a boolean to describe presence. `dns_drift` and `config_drift` compare a normalized token with the approved policy. Configured rules and effective reachability are separate observations. |
| `wan_ipv4`, `wan_ipv6` | `wan_exposure` observes `reachable`, `unreachable`, or `inconclusive`. Set `verified` to `true` only for independent, approved evidence scoped to the exact household endpoint and family. |
| `segments` | `segment_access` uses the same outcome values and includes `verified`. Identify the direction and vantage in the scope and the exact destination service in the subject. |
| `endpoint` | `endpoint_indicator` observes `indicated`, `clear`, or `unassessed`. Set `verified` to `true` only for an authenticated, attributable endpoint sensor or reviewed security record. Keep each indicator class in its own stable scope. |

`verified` is a statement by the supervised importer. Establish the source and its authorization before setting it. This stage analyzes files locally and does not contact routers, endpoints, WAN probes or external advisory services.

## Output and interpretation

The private report includes the evaluated path or device, its source, outcome, observation time, last import attempt, last complete observation, and freshness requirement. A clear outcome applies to the reported scope at its timestamp. Coverage tracks the records presented for that source. Unknown devices, incomplete paths, or unsupported sensors need either a scoped `unassessed` record or a coverage issue. An omitted inventory device does not prove absence.

### Optional inventory observation baseline

For scheduled inventory, the operator can stage `inventory-observed-baseline.json` in the private pilot directory. Use an owner-only file with exactly `version` set to `1`, a UTC whole-second RFC 3339 `observed_at` timestamp, and `subjects` containing up to 256 unique `device-` pseudonyms with 20 lowercase hexadecimal characters. Use the pilot's existing identity key and a reviewed set of identifiers from a supervised router observation. The scheduler leaves this file untouched.

The baseline records what has been seen. Device approval remains in the owner policy. An unfamiliar identity creates a `new_device` finding only when it appears once in the authenticated router list as online with a valid IP address and falls outside the observed baseline. Previously observed identities awaiting review, duplicate rows, offline rows, and passive-only neighbors stay unassessed. With the baseline file absent, unfamiliar identities stay unassessed. The aggregate reports counts without device identifiers.

Open findings clear after two distinct fresh complete observations that confirm the same subject and scope. A missing or failed source preserves its open findings and reports a coverage issue. The owner-only SQLite file stores current findings and up to 32 recent source snapshots for no more than 30 days. A separate bounded publisher reads the atomic `aggregate.prom` staging file. Only fixed source and finding category labels, counts, coverage flags and timestamps cross that interface. The private JSON report and database stay on the collector host.
