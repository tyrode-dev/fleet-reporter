# Changelog

The snapshot format is versioned (`socle.fleet-status/v1`). A change that a receiver could notice changes the version and is described here with the action for the receiver. Revisions of the format are tagged `format-vN` (the current one is `format-v1-rev3`; `format-v1` was withdrawn and must not be used, and `format-v1-rev2` stays as published); the receiving site pins one tag.

## Unreleased

- A host and a port (`localhost:443`, `db.example.test:8080`: a host with at least one letter, any number of labels, a colon directly followed by two to five digits from 10 to 65535) is treated like an address in a label: the collector reduces it to `_` and the sender, with its own separate test, refuses a fragment that carries one. A colon and digits in another form (`10:30:45`, `Note: 443`, `key:value`, `x:5`) is kept. The format and its fixtures are unchanged.
- Every colon is examined for a host and a port (overlapping candidates such as `x:70000.b:80` are no longer missed), the whole string is examined before the cut to 48 characters, and a claimed principal that is a host and a port is reduced whole. The module refuses a peer name with a colon or an IPv4 address at evaluation. The README states that the rule is the reporter's own.
- A daemon-supplied label or claimed principal longer than 256 characters is reduced whole to `_` instead of being examined in part (a colon beyond the examined part let the first 48 characters of a host through), and the endpoint scan is linear in its input. The README states the three guards on a peer name and what each form of claimed principal produces.

The module, the units, the sender and the checks: see `README.md`.

- Rehearsal mode (`services.fleet-status.rehearsal`): the units of normal operation collect and assemble on the real machine, and nothing is sent: the sender has no network (`IPAddressDeny=any`, `AF_UNIX` only, the name-service, resolver and bus sockets masked), signs with a throwaway key it makes in its private runtime directory, validates the snapshot with the format's validator, verifies its own signature, and writes one journal line of fixed codes and counts (`fleet-status-rehearsal v1 ...`), with nothing on standard error. A sandboxed unit `fleet-status-leak-check`, run as the sender's dynamic user with `CAP_NET_ADMIN` only after the sender, searches the text fields of the kept snapshot (raw and as the label filter writes them) for the machine's tunnel keys, endpoints and allowed addresses and for the configured keys, overlay addresses, endpoint host, accounts and home directories, and writes counts per class. The command `fleet-status-rehearsal-result` reads the two lines and says in plain words whether the rehearsal passed. `endpoint`, `keyId` and `signingKeyFile` may be unset in rehearsal only. The format and its fixtures are unchanged.
- The user units are read by their own unit, `fleet-status-user-units`, running as the carrier account with `ProtectHome=tmpfs` and only that account's `systemd/private` socket bound (read-only, ignored when absent), with no network; it runs this repository's code and `systemctl --user show` and nothing else. Its fragment is `user-units.json`; its failure is a terminal event with the section `user-units` and `unknown` states in the snapshot. The unit that runs the Tern binary no longer sees the account's runtime directory at all (before, a `readsUserUnits` host could reach every socket in it), and a Tern fragment that carries `units` is refused. `readsHome = true` keeps its meaning.
- The sender no longer talks to the service manager. A new unit, `fleet-status-system-units` (a dynamic user, no network, no capability, after the collectors), runs this repository's code and `systemctl show` for the declared system units and for the recorded `Result` of each collector unit, and hands both over in its fragment `system-units.json`; the sender reads that fragment like any other and classifies a failed collector from it. When that unit fails, the `services` section is in error with an entry `collect/<reason>` (the published format's rule for a failed section; `timeout`, `exit-failure` and `unavailable` come from the unit, `no-output` and `invalid` from the fragment). The sender's sandbox is tighter in both modes: the system bus socket is masked. Rehearsal no longer refuses a machine that runs `systemd-resolved`: the routes to a DNS query through the name-service cache, the resolver's own socket and the bus are shown closed in the virtual-machine test. The fragments between collectors and sender are internal; the published snapshot format, fixtures, vectors and tags are unchanged.
- A claimed name is captured whole and examined whole before it is cut to 48 characters (a long name that ended in an address was sent with its leading octets). The sender unit sets `LimitCORE=0`.

- The module's options are those of the work item plus `denyAddresses` (the ranges the sending unit cannot reach, because the overlays' ranges are the machine's to name) and, per Tern host, `readsHome` and `readsUserUnits`; the peer table is `peerTable` with a `wireguard` part (interface, key, name, `alwaysOn`) and an `overlay` part (address, name).
- The sender takes the `collect` reason of a failed collector from the unit's recorded result (`Result=timeout` is `timeout`, any other failure `exit-failure`) before it reads the fragment; an empty or missing fragment is `no-output`.
- The fragment of a collector is the part of the schema it feeds (WireGuard: `{"interfaces": [...]}`; a Tern host: the host's entry without its `id`, plus `units` for the user units its collector reads) or `{"error": "unavailable"}` / `{"error": "timeout"}`; the Tern host id comes from the file name.
- Only the Tern host declared as the user-unit carrier may report user units, and exactly the declared ones; a fragment that breaks this is refused on its own and the other sections still arrive. Declared user units are always listed (`unknown` states when their reader failed).
- Values taken from a daemon's answer are reduced field by field: a window is a lower-case word or `other`, a version a version-shaped token or `unknown`, names must be strings, and a label that looks like an address is replaced by the collector and refused by the sender.
- A fragment rewritten while it is read is refused; a WireGuard dump without an interface header is not a healthy interface with no peers; interface reads are joined before a collector answers.
- The module refuses a collector account that is empty, numeric, root or has uid 0, and a signing key path that is not canonical, has string context, or sits in a directory the sender needs; the key's directory is made inaccessible to the sender, and an empty `SetCredential=` default lets a missing key be reported as `sign/key-missing`.
- The sender checks a tunnel fragment's interface names against the declared interfaces and refuses address-shaped interface and peer names; it has its own test for an address inside a label (the collector's filter is a second, separate one) that finds an address whatever punctuation surrounds it, and the two are tested to agree.
- A carrier that answers without the `units` it is declared to read is refused (a failed carrier still yields `unknown` rows), and the transport value reserved for later (`fleet`) is refused in fragments.
- A fragment's change time is compared as well as its size and modification time; a tunnel dump whose interface line is not shaped like one (four empty columns) is not a healthy interface.
- The sender unit masks the key's directory, the top of its tree and `/run/secrets`, each once and ignored when absent; two units with the same emitted id are refused at evaluation.
- The scan recognises the unspecified IPv6 address standing alone.

## format-v1-rev3

Revision of `format-v1-rev2`; `format-v1-rev2` is not moved or deleted. Receivers that pinned it refresh `schema/` (unchanged), `fixtures/` and the recorded digest.

- **Counters are compared by value everywhere.** `sessionCount` written as `0.0` with sessions listed was accepted by the reference validator while a receiver that reads numbers as JavaScript does refused it; the rule now applies to every integral spelling (`invalid/session-count-decimal-below-listed.json`).
- New refused fixtures: 65 units (`invalid/units-65.json`) and a label that is a number (`invalid/label-not-a-string.json`).
- The README states the parsing rules a receiver must follow, including duplicate-aware parsing of the raw body.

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
