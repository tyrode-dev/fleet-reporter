# Changelog

The snapshot format is versioned (`socle.fleet-status/v1`). A change that a receiver could notice changes the version and is described here with the action for the receiver. Revisions of the format are tagged `format-vN` (the current one is `format-v1-rev2`; the tag `format-v1` was withdrawn and must not be used); the receiving site pins one tag.

## format-v1-rev2

First published revision of the snapshot format `socle.fleet-status/v1` (an earlier publication under the tag `format-v1` was withdrawn: pin `format-v1-rev2`).

- `schema/fleet-status-v1.schema.json`: the structure (JSON Schema 2020-12).
- `src/fleet_reporter/format.py`: the reference validator with the consistency rules the schema cannot express and a stable code for every violation.
- `fixtures/v1/`: synthetic fixtures (`valid/`, `invalid/`), `manifest.json` (verdict, violation code and whether the schema file alone refuses it), and `RECORDED_HASH`, the digest of the schema and the fixtures as defined in `tools/published-hash`.

Decisions the specification (`socle.fleet-status/v1`, section 5) left open, fixed by this revision:

- **Several Tern hosts.** Each Tern host is its own section `tern.<id>` for the errors list. `tern.status` is `error` when at least one declared host failed: every failed host has exactly one entry `tern.<id>` in `errors` and is absent from `tern.hosts`; the hosts that did answer are listed. It is `stale` when none failed and at least one fragment is older than 150 s, `ok` otherwise.
- **`peer` of a client** is `null` when the client has no name the reporter may send. A client that names itself (`source: "claimed"`) is `null` when `sessionNames` is `counts-only`.
- **Closed words.** `load`, `active`, `sub` and `result` of a unit match `[a-z-]{1,24}`; `host` and Tern host ids match `[a-z0-9-]{1,32}`; counters are integers from 0 to 2^53 - 1; `collectedAt` is `YYYY-MM-DDTHH:MM:SSZ` and a real calendar date.
- **Limits are not all reachable at once.** With every list at its maximum the body exceeds 64 KiB, so the body limit decides first (`fixtures/v1/valid/at-limits-*.json` reach the limits one group at a time).
- **Counters are values, not spellings.** `1.0` and `1e3` are the integers 1 and 1000, as a JSON Schema validator and JavaScript read them (`valid/counter-integral-spelling.json`); a fractional or non-finite number is refused.
- **The limit of eight Tern hosts counts failed hosts too:** listed hosts and hosts with an entry `tern.<id>` in `errors` together are at most eight (`invalid/tern-hosts-eight-listed-and-one-failed.json`).
- **User units.** A `services` section is `stale` when it lists user units read from a stale Tern fragment; user units that their reading host could not read are listed with every state `unknown` (`valid/partial-tern-error.json`, `valid/stale-sections.json`).
- **Errors in a snapshot** carry the stages `collect` and `handoff` only; `sign` and `send` exist only in the journal of the machine.

Action for a receiver: pin the tag `format-v1-rev2` (a receiver that copied the withdrawn tag refreshes its copy and its recorded digest). Copy, copy `schema/` and `fixtures/v1/` with the recorded hash (see `README.md`).
