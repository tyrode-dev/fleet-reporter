# fleet-reporter

A small program that runs on one machine of a fleet and reports the fleet's state (devices, tunnels, Tern hosts and sessions, services) to an administration site, as a signed snapshot sent at a fixed interval. It is published as a NixOS module.

**Status:** the snapshot format and its test data are published (tag `format-v1-rev3`); the module, its four units and timer, the sender and the checks are built. Two runs on the real machine wait for the owner (see [Waiting for the owner](#waiting-for-the-owner)). The machine test (a NixOS VM test) is a later work item.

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
| `endpoint` | Required. `https` URL, origin and path, no query, fragment or credentials. It is also the audience the signature is bound to, so it must equal, character for character, the audience the receiving site expects. |
| `host` | Required. The host name in the snapshot: `[a-z0-9-]{1,32}`. The site requires it to equal the host bound to the signing key. |
| `keyId` | Required. The key's identifier in the site's key registry, `[a-z0-9-]{1,32}`. |
| `signingKeyFile` | Required. Absolute path of the Ed25519 private key, PKCS#8 PEM (`openssl genpkey -algorithm ed25519`), written as a plain string (never interpolate a Nix path: that would copy the key into the store before the module can refuse it). Received as a path only and delivered to the sender with `LoadCredential=`; a non-canonical path, a path inside the store or one with string context is refused at evaluation. Its directory (at least two levels deep, `/run/secrets/fleet-status/` for instance), the top of the tree it sits in and the conventional `/run/secrets` are hidden from the sending unit (each once, each ignored when absent), so they hold the key and nothing the sender needs. Two units that would get the same id in the snapshot (a name and its `.service` spelling, names sharing their first 48 characters) are refused. The site's registry needs the raw public key: `openssl pkey -in KEY -pubout -outform DER \| tail -c 32 \| base64`. |
| `sessionNames` | `counts-only` (default): sessions are a count, and a client that names itself through the relay is reported without a name. `names`: session names and such client-reported device labels are reported, normalised to the schema's character set, and nothing else about a session. |
| `systemUnits` | System units whose state is reported (a name without a type suffix is a service). |
| `userUnits` | User units whose state is reported; read by the one Tern host with `readsUserUnits = true`, the only host whose fragment may carry them, and exactly these units. They are always listed: with every state `unknown` when that host could not read them. |
| `ternHosts.<id>` | One collector unit per Tern host (at most 8), running as `user` (a named account, never root or uid 0), with `binary` (answers `inspect --json` and `--version`), the unit's `environment` (where the daemon's socket is), `readsHome` (the binary lives under /home: the unit sees it read-only) and `readsUserUnits`. |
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

All four services are `Type=oneshot` with `TimeoutStartSec=30`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`, `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute` and `SystemCallFilter=@system-service`. Beside each setting, `nix/module.nix` says what evidence it rests on:

| Evidence | Settings |
|---|---|
| Recorded as working in the transient-unit experiment on the real machine (specification §4) | the wireguard unit's dynamic user with only `CAP_NET_ADMIN`, `IPAddressDeny=any`, `AF_NETLINK AF_UNIX` (read both interfaces, no TCP, no `/run/secrets`); the Tern collectors with no IP network; the sender as a dynamic user without capability reaching an HTTPS endpoint, with the fragment directory's group; `StandardOutput=truncate:` into a root `0750` directory and `LimitFSIZE=65536`; `ProtectSystem=strict` |
| This repository's checks (`tests/test_hardening.py`) | `MemoryDenyWriteExecute`: the program, `openssl`, `curl` and stand-ins for `wg` and `tern` run with the kernel's write-xor-execute rule on (`PR_SET_MDWE`, the rule systemd switches on), and the rule is shown to be in force. `SystemCallFilter=@system-service`: every system call of a full tick, traced with `strace`, is in the set `systemd-analyze syscall-filter @system-service` prints |
| The specification's design, not run on a real machine | the remaining sandboxing settings; `CapabilityBoundingSet=` empty on the sender and the Tern collectors; the sender's `IPAddressDeny` of link-local and multicast |
| Waits for the owner (below, `tools/owner_run.py`) | `MemoryDenyWriteExecute` and `SystemCallFilter` on the Tern collectors against the real Tern binary; the sender's `SetCredential=` default (a missing key still starts the unit and is reported as `sign/key-missing`); the sender's `InaccessiblePaths=` over the key's directory; name resolution of the real endpoint under the sender's address-family filter |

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
| `scan` | the repository holds no key, token, address outside the documentation ranges, home path or endpoint outside a short list, and the scan fails on planted examples |
| `style` | `ruff` and `nixfmt` |

`nix fmt` formats the Nix and Python files.

## Waiting for the owner

Two acceptance lines of the work item need the real machine and the real Tern binary and are not run by the checks:

1. `MemoryDenyWriteExecute` and `SystemCallFilter` confirmed against the real Tern binary, or dropped from the Tern collectors with the reason recorded below.
2. The snapshot of the real machine matches the schema and its leak check is clean, from a complete collection.

One command runs both, and the settings marked `[owner]` in `nix/module.nix`, before anything is activated. It uses a local stub receiver and a throwaway key: the real signing key is never loaded and the real instance is never contacted. Nothing in it is specific to a machine: every name it needs is an argument or is read from the system when it runs.

### What to run, step by step

1. **Build the units without activating anything.** In a checkout of the machine's configuration that declares the module:

   ```sh
   TOP=$(nix build --no-link --print-out-paths .#nixosConfigurations.<machine>.config.system.build.toplevel)
   ```

2. **Open a terminal on the machine and start the run** from a checkout of this repository, as root, with the units and the host of the real endpoint (it is only resolved, never contacted):

   ```sh
   sudo python3 tools/owner_run.py --units-dir "$TOP/etc/systemd/system" --endpoint-host <host of the real endpoint>
   ```

   Optional: `--key-id <id>` (default `owner-run`; it only names the throwaway key to the stub).
3. **Type the machine's host name when asked.** The run refuses to start (printing `refused: <reason>` and creating nothing) unless: it runs as root; standard input and output are terminals; no automation marker (`CI`, `GITHUB_ACTIONS`, `NONINTERACTIVE`, `TERM=dumb`) is set; and what you type equals the host name the system reports. That stops an unattended or scripted run from starting by accident; it is not authentication. It never asks for, reads out or prints a secret.
4. **Wait.** It does the following, in this order, and stops at the first part it cannot do:
   - refuses (`refused: fragment-directory-exists`) when the directory the units write their fragments to already exists, so a running reporter's fragments can never be truncated;
   - creates the group `fleet-status` if it is missing, and that directory, exclusively, and records that it did so before any interrupt can be delivered;
   - collects an inventory of what must never appear in a snapshot (the machine's peer keys, endpoints, allowed addresses, account name and home path) and stops with `inventory: FAILED <wg-peers|wg-endpoints|wg-allowed-ips|inventory-empty|account-name|home-path>` if any part is missing;
   - runs each Tern collector four times (all settings, without `MemoryDenyWriteExecute`, without `SystemCallFilter`, without both) and each collector once more, judging every run by the fragment it wrote, not by its exit status;
   - runs the sender against the stub with the throwaway key;
   - runs the sender, still with a throwaway key, with a missing key (it must report exactly one `sign/key-missing` event and exit non-zero), checks the masked paths against the expected set and that they are unreadable inside the sender's sandbox (with a control directory that shows masking works at all), and resolves the real endpoint host inside the sandbox;
   - removes what it created, whatever happened: known files one by one, then `rmdir` (never a recursive removal), the group only if it created it. A directory that still holds a file the run did not create, or a group that cannot be removed, fails the run.
5. **Read the result.** It prints one line per step, ending with `PASSED` or `FAILED: <n> step(s)`; the exit status is 0 only for `PASSED`. A line is a fixed step name, the dropped setting (`(nothing)` for none) and `ok` or `FAILED exit=<n> <code>`. The codes are fixed: `fragment-error-marker`, `fragment-empty`, `fragment-not-json`, `no-fragment`, `fragment-schema:<rule code>`, `user-units-unread`, `user-units-missing`, `probe-control-unreadable`, `masked-path-readable`, `mask-set-differs`, `key-directory-absent`, `mask-mechanism-ineffective`, `left-behind:<what>`. Counts are numbers (`inventory: ok (<n> literals)`, `schema=<n> leaks=<n> errors=<n> userUnitsUnread=<n>`). **Nothing a collector wrote, no key, no address and no path of the machine is printed.**
6. **Record the matrix** in the table below from the `hardening matrix` lines. A setting under which a Tern collector fails while it succeeds without it is dropped from that collector in `nix/module.nix` with the reason written here; a setting that passes is confirmed.

A passing run looks like this (abbreviated): `inventory: ok (<n> literals)`; every `hardening matrix: <unit>` line `ok` for the four variants of every Tern unit; every `collector:` line `ok`; `sender: post to the stub ok`; `stub verdict: complete, schema-valid, no leaks ok`; `sender: a missing key is reported once as key-missing ok`; `sender: the masked paths are the expected set ok`; `sender: the key's directory exists to be probed ok`; the mask probe and both controls `ok`; `sender: the endpoint host resolves under the filter ok`; and `PASSED`.

A collection counts as complete only when the stub answers 204 for a snapshot with no entry in `errors`, no leak, and user units that were really read: a Tern host declared to read user units whose rows are all `unknown` (the collector's fallback when the user manager does not answer) fails the run.

| Unit | All settings | Without MDWE | Without syscall filter | Without both |
|---|---|---|---|---|
| `fleet-status-tern-<id>` for each Tern host | not run | not run | not run | not run |

The pieces are also usable alone: `tools/hand_run.py` (one unit, `--matrix`, `--exec`; it refuses to run a unit that has a credential unless given a throwaway key with `--signing-key`) and `tools/stub_receiver.py` (the stub; `--allow-partial` accepts a partial snapshot; its output directory must not exist and is created private).

## Maintaining

Changing the format: edit `tools/make_fixtures.py` and the schema, run `python tools/make_fixtures.py`, then `tools/published-hash --write`, add an entry to `CHANGELOG.md`, and publish a new tag `format-vN` (a breaking change is a new schema version). Refreshing the vectors: see `vectors/SOURCE`.
