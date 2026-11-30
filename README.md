# fleet-reporter

A small program that runs on one machine of a fleet and reports the fleet's state (devices, tunnels, Tern hosts and sessions, services) to an administration site, as a signed snapshot sent at a fixed interval. It is published as a NixOS module.

**Status:** the snapshot format and its test data are published (tag `format-v1-rev3`); the module, its four units and timer, the sender and the checks are built. The module has a rehearsal mode that collects, validates and signs on the real machine and sends nothing (see [Rehearsal on the real machine](#rehearsal-on-the-real-machine)); its virtual-machine test is a package.

## What lives here, and what does not

| Here | Not here |
|---|---|
| The program: its collector units, the timer, the sender, their sandboxing | Which machines report, and where to |
| The NixOS module and its options | The values of those options |
| The snapshot format, versioned, with test data | The signing key |
| The checks: format, test data, units, scan | Any real machine name, address, key, user name or path |

A machine's configuration pins this repository, enables the module and sets its options. The site that receives the snapshots pins the same repository for the format and the test data.

See [`AGENTS.md`](AGENTS.md) for the rules of the repository.

## Using the module

```nix
{
  inputs.fleet-reporter.url = "github:tyrode-dev/fleet-reporter/<tag>";

  # in the machine's configuration:
  imports = [ inputs.fleet-reporter.nixosModules.default ];

  services.fleet-status = {
    enable = true;
    endpoint = "https://admin.example.test/api/fleet-status/ingest";
    host = "machine-1";
    keyId = "collector-1";
    signingKeyFile = "/run/keys/fleet-status-signing-key"; # a path, never a store path
    sessionNames = "counts-only";
    systemUnits = [ "example-daemon" ];
    userUnits = [ "example-user-unit" ];
    ternHosts = {
      host-a = {
        user = "example-tern";
        binary = "/opt/example/tern-a";
        environment.TERN_DAEMON_SOCKET = "/run/example/daemon.sock";
      };
      host-b = {
        user = "example-user";
        binary = "/opt/example/tern-b";
        readsHome = true;
        readsUserUnits = true;
        environment.XDG_RUNTIME_DIR = "/run/user/1000";
      };
    };
    peerTable = {
      wireguard.wg-a."AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" = {
        name = "peer-1";
        alwaysOn = true;
      };
      overlay."192.0.2.10" = "peer-1";
    };
    denyAddresses = [ "192.0.2.0/24" ];
  };
}
```

Every value above is a placeholder. No option has a default that names a machine or an address.

| Option | Meaning |
|---|---|
| `enable` | Turns the reporter on. Off: the module adds nothing (a check evaluates the whole system with and without it and compares). |
| `rehearsal` | Default off. On: the same units collect and assemble, the sender has no network and signs with a throwaway key, and a leak check and the command `fleet-status-rehearsal-result` are added; `endpoint`, `keyId` and `signingKeyFile` may then be unset. See [Rehearsal on the real machine](#rehearsal-on-the-real-machine). |
| `endpoint` | Required (except in rehearsal). `https` URL, origin and path, no query, fragment or credentials. It is also the audience the signature is bound to, so it must equal, character for character, the audience the receiving site expects. |
| `host` | Required (also in rehearsal). The host name in the snapshot: `[a-z0-9-]{1,32}`. The site requires it to equal the host bound to the signing key. |
| `keyId` | Required (except in rehearsal). The key's identifier in the site's key registry, `[a-z0-9-]{1,32}`. |
| `signingKeyFile` | Required (except in rehearsal). Absolute path of the Ed25519 private key, PKCS#8 PEM (`openssl genpkey -algorithm ed25519`), written as a plain string (never interpolate a Nix path: that would copy the key into the store before the module can refuse it). Received as a path only and delivered to the sender with `LoadCredential=`; a non-canonical path, a path inside the store or one with string context is refused at evaluation. Its directory (at least two levels deep, `/run/secrets/fleet-status/` for instance), the top of the tree it sits in and the conventional `/run/secrets` are hidden from the sending unit (each once, each ignored when absent), so they hold the key and nothing the sender needs. Two units that would get the same id in the snapshot (a name and its `.service` spelling, names sharing their first 48 characters) are refused. The site's registry needs the raw public key: `openssl pkey -in KEY -pubout -outform DER \| tail -c 32 \| base64`. |
| `sessionNames` | `counts-only` (default): sessions are a count, and a client that names itself through the relay is reported without a name. `names`: session names and such client-reported device labels are reported, normalised to the schema's character set, and nothing else about a session. |
| `systemUnits` | System units whose state is reported (a name without a type suffix is a service). |
| `userUnits` | User units whose state is reported; read by the one Tern host with `readsUserUnits = true`, the only host whose fragment may carry them, and exactly these units. They are always listed: with every state `unknown` when that host could not read them. |
| `ternHosts.<id>` | One collector unit per Tern host (at most 8), running as `user` (a named account, never root or uid 0), with `binary` (answers `inspect --json` and `--version`), the unit's `environment` (where the daemon's socket is), `readsHome` (the binary lives under /home: the unit sees it read-only) and `readsUserUnits` (the unit also reads the declared user units: `environment.XDG_RUNTIME_DIR` must be `/run/user/<uid>`; the unit keeps the home directories hidden and sees only that one directory, read-only, unless `readsHome` is set too; when the directory does not exist yet the unit still starts and the user units are reported `unknown`). |
| `peerTable.wireguard` | Interface → peer public key → `{ name; alwaysOn; }`. The interfaces named here are the ones reported (at most 8, 64 peers each). A key not listed is reported as `unknown`. `alwaysOn` is the "declared always connected" flag: only such a peer can read as down. Keys stay in the unit that reads WireGuard; the snapshot carries names only. |
| `peerTable.overlay` | Overlay address → peer name, to name the clients a Tern daemon reports. Never emitted. |
| `denyAddresses` | Ranges the sending unit cannot reach besides link-local and multicast: the machine's overlay networks. |

The interval is fixed: 60 seconds (`OnBootSec=1min`, `OnUnitActiveSec=60s`, `AccuracySec=5s`); there is no option.

### What the module adds

Four services, one timer, a group `fleet-status` and a tmpfiles rule `d /run/fleet-status 0750 root fleet-status -`. It restarts nothing that exists: the units are only started by the timer, `restartIfChanged` is off on all of them, and a check evaluates a system with and without the module and compares every unit file. The one existing unit whose definition changes is `systemd-tmpfiles-resetup.service`, which NixOS re-runs by itself whenever the set of tmpfiles rules changes, so that the new directory exists; a reviewed preview of the machine's configuration shows that line.

| Unit | Runs as | May | May not |
|---|---|---|---|
| `fleet-status-wireguard` | dynamic user, ambient `CAP_NET_ADMIN` only | ask the kernel for WireGuard state over netlink | open an IP socket (`IPAddressDeny=any`, `AF_NETLINK AF_UNIX`); take any input |
| `fleet-status-tern-<id>` | the Tern host's own account | run `tern inspect --json` on its socket; the carrier also `systemctl --user show` | use the network; hold a capability; write anywhere |
| `fleet-status-send` | dynamic user, group `fleet-status`, no capability | read the fragments and `systemctl show`; sign with the credential; post over HTTPS | reach link-local, multicast or `denyAddresses`; read WireGuard state; see the directory that holds the key |
| `fleet-status.timer` | | start the sender every 60 s | |
| `fleet-status-leak-check` (rehearsal only) | root, `CAP_NET_ADMIN` only, started by the sender when it ends | read the tunnel's state and the snapshot in the sender's runtime directory; write that directory | use the network; write elsewhere; see the secrets, user runtime and fragment directories |

All four services are `Type=oneshot` with `TimeoutStartSec=30`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`, `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute` and `SystemCallFilter=@system-service`. Beside each setting, `nix/module.nix` says what evidence it rests on:

| Evidence | Settings |
|---|---|
| Recorded as working in the transient-unit experiment on the real machine (specification §4) | the wireguard unit's dynamic user with only `CAP_NET_ADMIN`, `IPAddressDeny=any`, `AF_NETLINK AF_UNIX` (read both interfaces, no TCP, no `/run/secrets`); the Tern collectors with no IP network; the sender as a dynamic user without capability reaching an HTTPS endpoint, with the fragment directory's group; `StandardOutput=truncate:` into a root `0750` directory and `LimitFSIZE=65536`; `ProtectSystem=strict` |
| This repository's checks (`tests/test_hardening.py`) | `MemoryDenyWriteExecute`: the program, `openssl`, `curl` and stand-ins for `wg` and `tern` run with the kernel's write-xor-execute rule on (`PR_SET_MDWE`, the rule systemd switches on), and the rule is shown to be in force. `SystemCallFilter=@system-service`: every system call of a full tick, traced with `strace`, is in the set `systemd-analyze syscall-filter @system-service` prints |
| The specification's design, not run on a real machine | the remaining sandboxing settings; `CapabilityBoundingSet=` empty on the sender and the Tern collectors; the sender's `IPAddressDeny` of link-local and multicast |
| Waits for the real machine (see "Rehearsal on the real machine") | `MemoryDenyWriteExecute` and `SystemCallFilter` on the Tern collectors against the real Tern binary; the sender's `SetCredential=` default (a missing key still starts the unit and is reported as `sign/key-missing`); the sender's `InaccessiblePaths=` over the key's directory; name resolution of the real endpoint under the sender's address-family filter |

### Hand-off and failures

A collector never writes a file: systemd opens `/run/fleet-status/<section>.json` as the collector's standard output before dropping privileges. The sender treats each fragment as untrusted input: it opens it relative to the directory without following links and without blocking, refuses anything that is not a regular file, reads at most 16 KiB, takes the section from the file name, and validates the content against its part of the schema; peer names must be in the table (or `unknown`). A fragment older than 150 s makes its section `stale`.

Every unsuccessful part of a run ends as one journal line and nothing more: `evt=fleet.collector.terminal stage=<stage> reason=<reason> section=<section|sender>`, with the stage and reason from a closed list, and for a failed section the same pair is its entry in `errors`.

| Stage | Reasons |
|---|---|
| `collect` | `unavailable`, `timeout`, `exit-failure`, `no-output` |
| `handoff` | `oversize`, `not-regular-file`, `invalid`, `unknown-peer-name` |
| `sign` (journal only) | `key-missing`, `key-invalid` |
| `send` (journal only) | `network`, `timeout`, `redirect`, `rejected` |

A collector, the sender's children and the `curl` call each settle exactly once (`src/fleet_reporter/children.py`): a timeout, an overflow, a closed pipe and a late exit all report to one settler, the first report is the outcome and later ones are dropped. Sending uses `curl --proto =https --max-redirs 0 --max-time 10`; a non-2xx answer fails the unit; nothing retries inside a run.

## The snapshot format

`socle.fleet-status/v1` is defined by files in this repository, published at a tag (`format-v1-rev3` for the current revision):

| File | What it is |
|---|---|
| `schema/fleet-status-v1.schema.json` | The structure, as JSON Schema 2020-12. |
| `src/fleet_reporter/format.py` | The reference validator: the structure and the consistency rules JSON Schema cannot express, with a stable code per violation. |
| `fixtures/v1/valid/`, `fixtures/v1/invalid/` | Synthetic snapshots, one file per case, and `fixtures/v1/manifest.json`: for each file the verdict, the violation code a refused file must raise and whether the schema file alone refuses it. |
| `fixtures/v1/RECORDED_HASH` | The digest of the schema and the fixtures, defined in `tools/published-hash`. |
| `CHANGELOG.md` | What changed between tags and what a receiver must do. |

### How a receiver pins and reads the format

A receiving project (for instance a JavaScript site) pins a tag and keeps a copy of the files with the digest and the tag's commit:

```sh
git clone --depth 1 --branch format-v1-rev3 https://github.com/tyrode-dev/fleet-reporter.git /tmp/reporter
git -C /tmp/reporter rev-parse HEAD                  # record: the commit the tag points at
mkdir -p vendor/fleet-reporter && cp -r /tmp/reporter/schema /tmp/reporter/fixtures vendor/fleet-reporter/
cat /tmp/reporter/fixtures/v1/RECORDED_HASH         # record: the digest
```

The same files are available without a clone at `https://raw.githubusercontent.com/tyrode-dev/fleet-reporter/format-v1-rev3/<path>`.

The digest is the SHA-256 of a listing: every file under `schema/` and `fixtures/v1/` except `fixtures/v1/RECORDED_HASH`, paths relative to the repository root sorted bytewise, one line `<sha256 hex of the file>  <path>` and a line feed per file. In JavaScript (Bun or Node), run from the directory that holds `schema/` and `fixtures/`:

```js
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";

const files = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const path = `${dir}/${name}`;
    if (statSync(path).isDirectory()) walk(path);
    else if (path !== "fixtures/v1/RECORDED_HASH") files.push(path);
  }
};
walk("schema");
walk("fixtures/v1");
files.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const listing = files.map((f) => `${sha(readFileSync(f))}  ${f}\n`).join("");
console.log(sha(listing)); // equals the recorded digest, or the copy was edited
```

The site's check compares that digest with the one it recorded and fails when they differ, then reads `fixtures/v1/manifest.json`: every `valid` file must be accepted by the site's validator, every `invalid` file refused (the file's `code` names the rule). The schema file can be loaded by any JSON Schema 2020-12 validator; it refuses every `invalid` file whose manifest entry says `jsonSchemaRefuses: true`, and the rest need the consistency rules, which the site implements (see `format.py`, one function per rule). **Parsing rules a receiver must follow** (the reference validator and the fixtures agree on them): parse the raw body strictly, as UTF-8 JSON, with a parser that **reports duplicate object keys** (`JSON.parse` silently keeps the last one and would accept `invalid/duplicate-key.json`; use a duplicate-aware or token-preserving parser, or scan the raw text) and refuses `NaN`, `Infinity` and nesting too deep to parse. Counters are read **by value**: `3`, `3.0` and `3e0` are the same integer, a fractional or non-finite number is refused, and every rule that compares a counter (for instance `sessionCount` against the sessions listed) applies to the value whatever its spelling. The body bound (64 KiB) is checked on the raw bytes before parsing.

A change that a receiver could notice is a new tag and an entry in `CHANGELOG.md`.

### The reporter's own label rule (stricter than the published pattern)

The published label pattern (`[A-Za-z0-9 ._:@+-]{1,48}`) accepts a string such as `localhost:443`; a receiver that refuses endpoints would reject the whole snapshot. This is therefore a rule of the **reporter**, not of the format, and nothing under `schema/` or `fixtures/` carries it. In names mode the reporter reduces a label to `_` when it:

- reads as an IPv4 or IPv6 address anywhere in it, whatever punctuation surrounds it; or
- reads as an **endpoint**, a host and a port: letters, digits, dots and hyphens with at least one letter (any number of labels), directly followed by a colon and two to five digits, 10 to 65535, with no leading zero, not followed by a letter or digit. Every host is examined, so a rejected candidate never hides one that overlaps it (`x:70000.b:80`), and the whole string is examined before it is cut to 48 characters. `word:25` is reduced on purpose (it cannot be told from a host named `word` on port 25); `10:30:45`, `key:value`, `Note: 443`, `x:5` and `ratio 1:25` are kept.

**Inspection budget.** Only the first 256 characters of a value are ever examined, and a value longer than that is not cut: it is reduced whole to `_` (a session name, and a claimed principal alike). So a colon beyond the examined part can never let a host prefix through, and the work on a daemon-supplied string is bounded. The scan for an endpoint is linear in the input.

**Claimed device labels.** A claimed label comes only from a principal of the form `tern@<name>` (name of up to 48 letters, digits, dots, underscores and hyphens). What each form produces:

| Principal | Peer in the snapshot |
|---|---|
| `user@host`, `user@host:443` (not the `tern@` form) | none: no peer is recorded |
| `tern@phone-x` | `phone-x`, source `claimed` |
| `tern@db:443` (the whole principal is a host and a port) | `_`, source `claimed`: reduced whole, because the host would otherwise be sent without its port |
| a `tern@` principal longer than 256 characters | `_`, source `claimed` |

**Three distinct guards on a peer name** (each stands alone; none is a subset of another):

1. The module refuses, at evaluation and naming `services.fleet-status.peerTable`, ANY peer name of the machine's own configuration that contains a colon, and any that contains an IPv4 dotted quad (a name there is sent as it is).
2. The collector reduces a daemon-supplied label to `_` when it reads as an address or as an endpoint (a host and a port), or exceeds the inspection budget.
3. The sender, independently, refuses a fragment whose label reads as an address or as an endpoint. It does not refuse every colon: `10:30:45`, `key:value` and `x:5` pass it.

## The signature

The signed bytes are those of `socle.ingest/v1` (the format identifier, the audience, the key id, the timestamp as decimal text, each followed by a line feed, then the raw body). `vectors/socle-ingest-v1.json` is a verbatim copy of the published signature test vectors of the signed-ingest format, as used by the receiver's reference verifier, with its description in `vectors/SOURCE` and its hash in `vectors/SHA256SUMS`. Their key pair was generated once and its private half discarded, so this repository holds public halves only: the checks build the signed bytes with the sender's code and compare them with every case, verify every recorded signature with the public half (valid cases verify, every invalid case does not), and verify signatures the sender makes with a throwaway key at run time over the same construction. What is not proven: that the sender, given the vectors' private key, reproduces the vectors' signatures byte for byte (that key no longer exists).

## Checks

`nix flake check` from a clean clone runs every check; no network and no machine is needed once the inputs are in the store. Under an empty environment the run needs `HOME` (a writable home for Nix's caches) and `PATH` (to find `nix`); nothing else.

| Check | What it shows |
|---|---|
| `published-hash` | the schema and fixtures hash to `fixtures/v1/RECORDED_HASH`, and the check fails on an edited, added or removed file; the vectors are the recorded copy |
| `format` | the reference validator and the schema file give each fixture its manifest verdict, for exactly its own reason |
| `sender` | assembly and signing reproduce every fixture from the fragments it implies; a fragment with an error gives a valid partial snapshot; hostile fragments (symlink, FIFO, directory, oversized, malformed, foreign peer name) become error markers; every unsuccessful run emits exactly one classified event; a run settles once; the signed bytes match the vectors; `counts-only` carries no session name and `names` names and labels and nothing else; |
| `hardening` | the program under the kernel's write-xor-execute rule, and its system calls against `@system-service` |
| `module` | the module evaluates; its options, units, sandboxing, hand-off and footprint are as described above; misconfigurations are refused |
| `rehearsal`, `leakcheck` (in `sender`) | the rehearsing sender builds, validates, signs and verifies, sends nothing and writes one fixed line; the leak check finds each class of inventory and reports counts, never the item; the inventory grammar refuses malformed rows; the result command reads the journal lines and judges them |
| `vm-test-evaluates` | the virtual-machine test of rehearsal mode evaluates (it is built by `nix build .#rehearsal-vm-test`, not by a check) |
| `scan` | the repository holds no key, token, address outside the documentation ranges, home path or endpoint outside a short list, and the scan fails on planted examples |
| `style` | `ruff` and `nixfmt` |

`nix fmt` formats the Nix and Python files.

## Rehearsal on the real machine

The module has two states. Both run the same units, with the same accounts, sandboxes and timer.

| | Normal operation (`rehearsal = false`, the default) | Rehearsal (`rehearsal = true`) |
|---|---|---|
| Needs | `endpoint`, `keyId`, `signingKeyFile` | `host` only (`endpoint`, `keyId`, `signingKeyFile` may be unset) |
| Sender's network | IPv4, IPv6 and the system bus; link-local, multicast and `denyAddresses` refused | none: `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`. Sending is impossible, not skipped |
| Key | the configured one, handed over as a credential | a throwaway Ed25519 key the sender makes in its private runtime directory, uses once and deletes; never persistent, never logged. A configured `signingKeyFile` is not read and is not handed to the unit, but its directory stays masked |
| Snapshot | signed and posted to the endpoint | built, validated by the format's own validator, signed, its own signature verified, then kept only as `/run/fleet-status-rehearsal/snapshot.json` (mode 0600, replaced at each run) until the leak check has read it and removed it |
| Journal | one classified event per unsuccessful run (stage, reason, section) | one line from the sender and one from the leak check, below |
| Extra | nothing | the unit `fleet-status-leak-check` (root, sandboxed, no network) and the command `fleet-status-rehearsal-result` |

### Reading the result

Run, as any account that can read the journal, and without privilege:

```
fleet-status-rehearsal-result
```

It changes nothing. It prints `rehearsal: PASSED` and exits 0 when every one of these holds for the latest run, and otherwise prints `rehearsal: NOT PASSED` with one plain sentence per problem and exits 1 (exit 2: the journal could not be read):

- every collector ran and every section (`wireguard`, `services`, `tern`) is `ok`; a collector that failed shows as its section in error with the `stage.reason` code (`collect.timeout`, `collect.exit-failure`, `collect.unavailable`, `collect.no-output`, `handoff.*`);
- the snapshot is valid (`schema=valid`) and its signature verified (`signature=verified`);
- the leak check found nothing (`found=0` for each class) and could read its inventory and the snapshot;
- the declared user units were positively read (`userunits.read` equals `userunits`).

The lines behind it are written by the units themselves (`journalctl -u fleet-status-send -u fleet-status-leak-check`). Every token is a word from a closed list or a number: no name, label, address or key a collector controls ever appears.

```
fleet-status-rehearsal v1 verdict=pass schema=valid signature=verified size=<bytes> wireguard=ok services=ok tern=ok interfaces=<n> peers=<n> hosts=<n> sessions=<n> units=<n> userunits=<n> userunits.read=<n> errors=<n> [error.<stage>.<reason>=<n> ...]
fleet-status-leak-check v1 result=pass snapshot=present error=none keys.checked=<n> keys.found=0 endpoints.checked=<n> endpoints.found=0 addresses.checked=<n> addresses.found=0 accounts.checked=<n> accounts.found=0 homes.checked=<n> homes.found=0
```

The leak check reads what the machine knows must never appear: the tunnel's peer keys and its own key (`wg show all peers` and `public-key`), their endpoints and allowed addresses, the keys, overlay addresses and endpoint host of the configuration, and the collectors' accounts and home directories. It searches the snapshot for each (a key without its padding; an address in each spelling; case-insensitively) and reports counts per class, never the item. A row of the tunnel's output that does not fit the grammar (family, prefix, brackets, port range) makes the whole inventory unusable and the check says `result=error error=inventory` instead of passing.

### From rehearsal to normal operation

1. Create the signing key on the machine, outside the repository and the store, in a directory of its own at least two levels deep; register its public half with the site.
2. Set `endpoint`, `keyId` and `signingKeyFile`, and set `rehearsal = false` (or remove it); rebuild and switch.
3. The next run signs with that key and posts. A missing key is reported once per run as `evt=fleet.collector.terminal stage=sign reason=key-missing section=sender`; a refused post as `stage=send reason=rejected`.
4. The leak check and `fleet-status-rehearsal-result` are gone with rehearsal. Going back to rehearsal removes the endpoint from the sender's reach again.

### What only the real machine can show

Everything the virtual-machine test and the checks can prove is proved there (below). These items cannot be shown without the real machine, and each is tied to the line that shows it:

| What | Shown by |
|---|---|
| The real Tern binary runs under `MemoryDenyWriteExecute` and the `@system-service` filter | the `tern` section is `ok` and `hosts` equals the number of hosts; otherwise `error.collect.exit-failure` or `error.collect.unavailable` for that section. Record the outcome here, or drop the setting from the Tern collectors with the reason |
| The real user manager supplies the declared user units | `userunits.read` equals `userunits`; a lower count means the carrier could not read them (`unknown` rows) |
| The tunnel collector reads the real interfaces and names the peers | `wireguard=ok`, `interfaces` and `peers` match the table; an unlisted peer is `unknown` in the snapshot |
| The snapshot of the real machine is complete and valid | `schema=valid`, `size` below the 64 KiB limit, `errors=0` |
| The real inventory never reaches the snapshot | `result=pass` and every `found=0` on the real tunnel's keys, endpoints and allowed addresses and the real accounts and home directories; `error=inventory` means the real `wg show` output did not fit the grammar (report the class, not the output) |
| The sender needs no network in rehearsal on the real machine | `verdict=pass signature=verified` with the sender's address families reduced to the local socket |
| The masks over the key's directory do not stop the unit from starting | the sender runs at all in rehearsal with the configured `signingKeyFile` set (its directory masked with a leading `-`, ignored if absent) |
| Name resolution of the real endpoint, the `SetCredential=` default with an absent key, and the real key | only normal operation shows these: the first normal run's `evt=...stage=send reason=network` (resolution) or `stage=sign reason=key-missing` |

### The virtual-machine test

`nix build .#rehearsal-vm-test` boots two guests with the module in rehearsal mode, a synthetic tunnel interface (documentation addresses, repeated-byte keys), a stub workspace program, accounts (one with a user manager and a user unit) and a secrets directory, and asserts from the journal and from inside the real units' sandboxes: a passing rehearsal; a hung collector (its section is an error, the rest intact); a planted leak (a peer named like a key) caught by class and count; that the sender cannot open a network connection (address-family filter and address rule each alone and together, with a positive control); that the tunnel collector cannot open a network connection yet reads the tunnel and cannot read the secrets directory; that the sender can read neither the tunnel nor the secrets directory; that the leak check cannot write outside its runtime directory, cannot reach the network or the secrets directory; and that the carrier of user units sees its own runtime directory and no home. It is a package, not a check, because it needs a machine that can run virtual machines: `nix flake check` only evaluates it (`vm-test-evaluates`).

It does not show that a snapshot arrives signed at a receiver and verifies against the vectors: nothing is sent in rehearsal. That line belongs to normal operation; the signed bytes are checked against the published vectors by the `sender` check, and the rehearsal verifies its own signature.

## Maintaining

Changing the format: edit `tools/make_fixtures.py` and the schema, run `python tools/make_fixtures.py`, then `tools/published-hash --write`, add an entry to `CHANGELOG.md`, and publish a new tag `format-vN` (a breaking change is a new schema version). Refreshing the vectors: see `vectors/SOURCE`.
