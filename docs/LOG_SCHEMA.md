# Execution log schema

`sinterd` writes JSON Lines to stdout. Read one JSON object per line and select by field name. Diagnostics go to stderr. The five fields below describe every `open_exec` record.

| Field | Values and meaning |
| --- | --- |
| `event` | `open_exec` means the kernel reported an execution open. The program may still fail to launch. |
| `mode` | Active daemon mode, one of `monitor`, `standalone` or `lockdown`. A guarded service reports `monitor` while waiting for desktop readiness. Developer builds use `lockdown`. |
| `system_policy` | `blocked` for an explicit deny, `approved` for a system-wide allow, `unknown` for neither, or `unavailable` if the policy or digest is missing. Denies take precedence. |
| `decision` | `allow` or `deny`. Monitor always reports `allow` because it only observes. Enforcement records the response sent to the kernel. |
| `reason` | Why Sinter reached that decision. See the table below. |

Each execution record also includes a numeric `pid`, a `path_hint` string or null, and `sha256` as 64 lowercase hexadecimal characters or null. A failed measurement adds a `measurement_error` string. The digest comes from the event descriptor. Treat the path as sensitive, untrusted display text. It may be stale, lossy or unavailable.

## Reading a decision

This illustrative standalone record shows an account accepting a single launch. The system-wide policy remains unchanged.

```json
{"event":"open_exec","mode":"standalone","system_policy":"unknown","decision":"allow","reason":"once","pid":1234,"path_hint":"/mnt/sinter-test/example","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

Account grants and compiler output grants can also allow a digest with `system_policy: "unknown"`. Monitor can report `blocked` and still allow the open. Its policy field alone cannot predict every enforcing decision.

| Decision | Reasons |
| --- | --- |
| Allow | `monitor` observes without enforcing. `local_exception` matches an administrator hash. `approved` matches a publisher-backed approval. `developer_build` matches a compiler output grant. |
| Allow | `once` and `always` reflect the current prompt. `standalone_saved` matches a loaded unsigned account grant. `saved` matches a grant saved during this run. |
| Deny | `blocked` matches an explicit deny. `inactive_publisher` indicates disabled publisher trust. `unapproved` means no applicable approval. `measurement_failed` means hashing failed. |
| Deny | `no_prompt` means prompting was unavailable or busy. `declined_or_expired` includes rejection, timeout, agent errors and failed rechecks. `save_failed` means persistence failed. |

## Filtering and migration

For a saved log named `events.jsonl`, list denials or inspect opens without a system-wide rule.

```sh
jq 'select(.decision == "deny")' events.jsonl
jq 'select(.system_policy == "unknown") | {mode, path_hint, decision, reason}' events.jsonl
```

Older enforcement logs used `event: "decision"` and a boolean `allow`. Replace `.allow == false` with `.decision == "deny"`. To select only enforcement opens, use `.event == "open_exec" and .mode != "monitor"` on new logs. Older monitor records omitted `sha256` on measurement failure.

## Coverage limits

Monitor overflow emits `{"event":"queue_overflow","coverage":"incomplete"}` separately from execution records. Enforcement reports kernel overflow on stderr. A full worker queue can deny a request without a JSON record. Notifications can merge and workers can finish out of order. See [enforcement limits](ENFORCEMENT.md) before relying on log completeness.
