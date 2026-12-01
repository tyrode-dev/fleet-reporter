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
| `userUnits` | User units whose state is reported, and exactly these. They are read by their own small unit, `fleet-status-user-units`, which runs as the account of the one Tern host with `readsUserUnits = true`. They are always listed: with every state `unknown` when that unit could not read them (its failure is then a terminal event with the section `user-units`, and no error entry in the snapshot, which has no section for it). |
| `ternHosts.<id>` | One collector unit per Tern host (at most 8), running as `user` (a named account, never root or uid 0), with `binary` (answers `inspect --json` and `--version`), the unit's `environment` (where the daemon's socket is), `readsHome` (the binary lives under /home: the unit sees it read-only) and `readsUserUnits` (this account runs the user manager that owns the declared user units: `fleet-status-user-units` runs as it, and `environment.XDG_RUNTIME_DIR` must be `/run/user/<uid>`; the unit that runs the workspace program never sees that directory, with or without `readsHome`). |
| `peerTable.wireguard` | Interface → peer public key → `{ name; alwaysOn; }`. The interfaces named here are the ones reported (at most 8, 64 peers each). A key not listed is reported as `unknown`. `alwaysOn` is the "declared always connected" flag: only such a peer can read as down. Keys stay in the unit that reads WireGuard; the snapshot carries names only. |
| `peerTable.overlay` | Overlay address → peer name, to name the clients a Tern daemon reports. Never emitted. |
| `denyAddresses` | Ranges the sending unit cannot reach besides link-local and multicast: the machine's overlay networks. |

The interval is fixed: 60 seconds (`OnBootSec=1min`, `OnUnitActiveSec=60s`, `AccuracySec=5s`); there is no option.

### What the module adds

Five kinds of service (six in rehearsal: the leak check; the Tern collector is one unit per host), one timer, a group `fleet-status` and a tmpfiles rule `d /run/fleet-status 0750 root fleet-status -`. It restarts nothing that exists: the units are only started by the timer, `restartIfChanged` is off on all of them, and a check evaluates a system with and without the module and compares every unit file. The one existing unit whose definition changes is `systemd-tmpfiles-resetup.service`, which NixOS re-runs by itself whenever the set of tmpfiles rules changes, so that the new directory exists; a reviewed preview of the machine's configuration shows that line.

| Unit | Runs as | May | May not |
|---|---|---|---|
| `fleet-status-wireguard` | dynamic user, ambient `CAP_NET_ADMIN` only | ask the kernel for WireGuard state over netlink | open an IP socket (`IPAddressDeny=any`, `AF_NETLINK AF_UNIX`); take any input |
| `fleet-status-tern-<id>` | the Tern host's own account | run `tern inspect --json` on its socket | use the network (a network namespace of its own, so no abstract socket of the account's either); hold a capability; write anywhere; see the account's runtime directory (its user manager's and agents' sockets): `/run/user` is inaccessible to it whatever `readsHome` says, because `ProtectHome=read-only` would leave it visible and a process of the account could then start an unsandboxed process through its user manager |
| `fleet-status-user-units` (when `userUnits` is set) | the carrier account | run this repository's code and `systemctl --user show`, through the one socket `/run/user/<uid>/systemd/private`, which it can use to talk to **that account's user manager** (and so, in principle, to start units there: it runs no workspace program and nothing else of the program's, and has no network) | use the network; see any other file of the runtime directory or any home directory |
| `fleet-status-system-units` | dynamic user, no capability, after the collectors | run this repository's code and `systemctl show` (over the system bus) for the declared `systemUnits` and for the recorded `Result` of each collector unit; hand both over in its fragment | use the network; write anywhere |
| `fleet-status-send` | dynamic user, group `fleet-status`, no capability | read the fragments; sign with the credential; post over HTTPS; resolve the endpoint's name | reach link-local, multicast or `denyAddresses`; read WireGuard state; see the directory that holds the key; **talk to the service manager or anything on the system bus** (its socket is masked) |
| `fleet-status.timer` | | start the sender every 60 s | |
| `fleet-status-leak-check` (rehearsal only) | the sender's dynamic user, ambient `CAP_NET_ADMIN` only, started by the sender when it ends | read the tunnel's state and the snapshot in the sender's runtime directory; write that directory | use the network; write elsewhere; read a file only root can read; see the secrets, user runtime and fragment directories. It can still change the tunnel's settings: reading and writing a WireGuard device are both administrative operations of the kernel, so the capability that lets it read the tunnel lets it set it (the tunnel collector has the same power); it cannot be avoided with this capability, and the unit exists only in rehearsal |

All the services are `Type=oneshot` with `TimeoutStartSec=30`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`, `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute` and `SystemCallFilter=@system-service`. Beside each setting, `nix/module.nix` says what evidence it rests on:

| Evidence | Settings |
|---|---|
| Recorded as working in the transient-unit experiment on the real machine (specification §4) | the wireguard unit's dynamic user with only `CAP_NET_ADMIN`, `IPAddressDeny=any`, `AF_NETLINK AF_UNIX` (read both interfaces, no TCP, no `/run/secrets`); the Tern collectors with no IP network; the sender as a dynamic user without capability reaching an HTTPS endpoint, with the fragment directory's group; `StandardOutput=truncate:` into a root `0750` directory and `LimitFSIZE=65536`; `ProtectSystem=strict` |
| This repository's checks (`tests/test_hardening.py`) | `MemoryDenyWriteExecute`: the program, `openssl`, `curl` and stand-ins for `wg` and `tern` run with the kernel's write-xor-execute rule on (`PR_SET_MDWE`, the rule systemd switches on), and the rule is shown to be in force. `SystemCallFilter=@system-service`: every system call of a full tick, traced with `strace`, is in the set `systemd-analyze syscall-filter @system-service` prints |
| The specification's design, not run on a real machine | the remaining sandboxing settings; `CapabilityBoundingSet=` empty on the sender and the Tern collectors; the sender's `IPAddressDeny` of link-local and multicast |
| Waits for the real machine (see "Rehearsal on the real machine") | `MemoryDenyWriteExecute` and `SystemCallFilter` on the Tern collectors against the real Tern binary; the sender's `SetCredential=` default (a missing key still starts the unit and is reported as `sign/key-missing`); the sender's `InaccessiblePaths=` over the key's directory; name resolution of the real endpoint under the sender's address-family filter |

### Hand-off and failures

A collector never writes a file: systemd opens `/run/fleet-status/<section>.json` as the collector's standard output before dropping privileges. The sender treats each fragment as untrusted input: it opens it relative to the directory without following links and without blocking, refuses anything that is not a regular file, reads at most 16 KiB, takes the section from the file name, and validates the content against its part of the schema; peer names must be in the table (or `unknown`). A fragment older than 150 s makes its section `stale`.

The fragments are `wireguard.json`, `tern-<id>.json`, `system-units.json` (written by `fleet-status-system-units`: `{"units": [...], "results": {<collector unit>: <result word>}}`) and, when `userUnits` is set, `user-units.json` (written by `fleet-status-user-units`; a Tern fragment may not carry `units`). **The fragments are internal to this repository**, between the collectors and the sender: the published snapshot format, its fixtures, the vectors and the tags are unchanged. The sender does not talk to the service manager: the recorded `Result` of each collector comes in `system-units.json`, and a collector that timed out or failed is classified from it (`timeout`, or `exit-failure`). When the `system-units` unit itself fails (the manager does not answer, or the unit is killed), the published format's rule for a failed section applies: the `services` section is in error, carries no units, and has one entry in `errors` with stage `collect` and the reason (`timeout`, `exit-failure` or `unavailable`; `no-output` or `invalid` when its fragment is missing or malformed); the collectors' own fragments are then read without a recorded result.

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

**Inspection budget.** A value of 256 characters or fewer is examined whole. A value longer than that is **not examined at all**: it is reduced whole to `_` (a session name, and a claimed principal alike). So a colon beyond the examined part can never let a host prefix through, and the work on a daemon-supplied string is bounded. The scan for an endpoint is linear in the input.

**Claimed device labels.** A claimed label comes only from a principal of the form `tern@<name>` (a name of letters, digits, dots, underscores and hyphens: captured whole, examined whole, and only then cut to 48 characters). What each form produces:

| Principal | Peer in the snapshot |
|---|---|
| `user@host`, `user@host:443` (not the `tern@` form) | none: no peer is recorded |
| `tern@phone-x` | `phone-x`, source `claimed` |
| `tern@db:443` (the whole principal is a host and a port) | `_`, source `claimed`: reduced whole, because the host would otherwise be sent without its port |
| `tern@` followed by a name that ends in an address (IPv4 or IPv6) or an endpoint, of any length up to the budget (`tern@xxxxxxxx…192.0.2.77`, `tern@xxxx2001:db8::7`) | `_`, source `claimed`: the whole principal is examined before the name is cut, and an address anywhere in it reduces it (a fixed-seed fuzz test covers IPv4, IPv6 and endpoint tails) |
| `xtern@phone`, `user@h tern@phone` (the pattern is not anchored) | `phone`, source `claimed` |
| `tern@db:0443` (a port with a leading zero is not a port) | `db`, source `claimed` |
| `tern@` and more than 48 letters, digits, dots, underscores or hyphens | the first 48 characters, source `claimed` |
| a `tern@` principal longer than 256 characters | `_`, source `claimed` |

**Three distinct guards on a peer name** (each stands alone; none is a subset of another):

1. The module refuses, at evaluation and naming `services.fleet-status.peerTable`, ANY peer name of the machine's own configuration that contains a colon, and any that contains an IPv4 dotted quad (a name there is sent as it is).
2. The collector reduces a daemon-supplied label to `_` when it reads as an address or as an endpoint (a host and a port), or exceeds the inspection budget.
3. The sender, independently, refuses a fragment whose label reads as an address or as an endpoint. It does not refuse every colon: `10:30:45`, `key:value` and `x:5` pass it.

## The signature

The signed bytes are those of `socle.ingest/v1` (the format identifier, the audience, the key id, the timestamp as decimal text, each followed by a line feed, then the raw body). `vectors/socle-ingest-v1.json` is a verbatim copy of the published signature test vectors of the signed-ingest format, as used by the receiver's reference verifier, with its description in `vectors/SOURCE` and its hash in `vectors/SHA256SUMS`. Their key pair was generated once and its private half discarded, so this repository holds public halves only: the checks build the signed bytes with the sender's code and compare them with every case, verify every recorded signature with the public half (valid cases verify, every invalid case does not), and verify signatures the sender makes with a throwaway key at run time over the same construction. What is not proven: that the sender, given the vectors' private key, reproduces the vectors' signatures byte for byte (that key no longer exists).

## Checks

The checks run on GitHub-hosted machines on every pull request and on `main` (`.github/workflows/check.yml`): the job `flake-check` runs `nix flake check` on a fresh machine (it fails if no check ran, which would mean everything was cached) and the job `vm-test` builds the virtual-machine test with `/dev/kvm` made available. A pull request is merged only when both are green. By hand, the same two commands from a clean clone work (the virtual-machine test needs about 5 GiB of free memory, and hardware virtualisation to finish quickly). `nix flake check` needs no network and no machine once the inputs are in the store. Under an empty environment the run needs `HOME` (a writable home for Nix's caches) and `PATH` (to find `nix`); nothing else.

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

```nix
{
  services.fleet-status = {
    enable = true;
    rehearsal = true;
    host = "machine-1";
    ternHosts.host-a = { user = "example-tern"; binary = "/path/to/tern"; };
    # endpoint, keyId and signingKeyFile may stay unset in rehearsal
  };
}
```

| | Normal operation (`rehearsal = false`, the default) | Rehearsal (`rehearsal = true`) |
|---|---|---|
| Needs | `endpoint`, `keyId`, `signingKeyFile` | `host` only (`endpoint`, `keyId` and `signingKeyFile` may be unset) |
| Sender's network | IPv4 and IPv6, the name-service daemon's and the resolver's sockets (to resolve the endpoint), the journal; link-local, multicast and `denyAddresses` refused; the system bus and the Nix daemon's socket masked | none: `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, a network namespace of its own, and the bus, Nix daemon, name-service and resolver sockets masked. Sending is impossible, not skipped (what stays reachable: below) |
| Key | the configured one, handed over as a credential | a throwaway Ed25519 key the sender makes in its private runtime directory, uses once and deletes; never persistent, never logged, no core dump (`LimitCORE=0`). A configured `signingKeyFile` is not read and is not handed to the unit, but its directory stays masked |
| Snapshot | signed and posted to the endpoint | built, validated by the format's own validator, signed, its own signature verified, then kept only in the sender's runtime directory (`/run/private/fleet-status-rehearsal/snapshot.json`, reached as `/run/fleet-status-rehearsal/`; mode 0600, replaced at each run) until the leak check has read it and removed it itself. The directory (mode 0700, the dynamic user's) is declared identically by the sender and the leak check (same dynamic user, same `RuntimeDirectoryPreserve=yes`), so the service manager keeps it private between them and never migrates it; it stays, empty, until the next reboot |
| Journal | one classified event per unsuccessful run (stage, reason, section) | one line from the sender and one from the leak check, below; nothing on standard error |
| Extra | nothing | the unit `fleet-status-leak-check` and the command `fleet-status-rehearsal-result` |

### Reading the result

Run, as any account that can read the journal, and without privilege:

```
fleet-status-rehearsal-result
```

It changes nothing. **The verdict is for the sender unit's LATEST run**, not for the newest line in the journal: it asks the service manager (no privilege needed) when that unit last started and how that run ended, and counts a rehearsal line only if that run wrote it and it is recent. It prints `rehearsal: PASSED, for the sender's latest run` and exits 0 when every one of these holds, and otherwise prints `rehearsal: NOT PASSED` with one plain sentence per problem and exits 1 (exit 2: the journal or the service manager could not be read):

- the sender's latest run ended with `success` (a run that failed or timed out is named with its result, whatever an older line says), is not still in progress, and has written a rehearsal line newer than its own start (a run that wrote none is said so);
- that line is not older than **five intervals of the timer, 300 s** (the bound is derived from the timer's 60 s interval in the module); a pass that is old with nothing since is NOT PASSED;
- the leak check's own unit ran after that sender run, ended normally (`success`, or `exit-code` for a leak it found) and wrote its line after its own start; otherwise it "has not reported", never PASSED. The service manager's times are those since the machine started: after a reboot nothing has run yet and the command says so. The manager keeps a finished run's time and result only while the unit stays loaded, which it does while the timer is active (the normal case); if the sender unit has been unloaded the command also says it has not run, and fails closed.

And:


- every section (`wireguard`, `services`, `tern`) is `ok`; a collector that failed shows as its section in error with its `stage.reason` code;
- the snapshot is valid (`schema=valid`) and its signature verified (`signature=verified`);
- the leak check found nothing (`found=0` for each class) and could read its inventory and the snapshot;
- the declared user units were positively read (`userunits.read` equals `userunits`).

The `services` section (the system and user units' states) is kept unchanged for now and is planned for removal in a later revision of the format: machine and service facts will come from a separate inventory. The state words of a unit are mapped to the service manager's fixed vocabulary, and written `unknown` otherwise (a user manager belongs to the account that runs it).

The lines behind it are written by the units themselves (`journalctl -u fleet-status-send -u fleet-status-leak-check`). Every token is a word from a closed list or a number: no name, label, address or key a collector controls ever appears, and neither unit writes anything to standard error.

```
fleet-status-rehearsal v1 verdict=pass schema=valid signature=verified size=<bytes> wireguard=ok services=ok tern=ok interfaces=<n> peers=<n> hosts=<n> sessions=<n> units=<n> userunits=<n> userunits.read=<n> errors=<n> [error.<stage>.<reason>=<n> ...]
fleet-status-leak-check v1 result=pass snapshot=present error=none keys.checked=<n> keys.found=0 endpoints.checked=<n> endpoints.found=0 addresses.checked=<n> addresses.found=0 accounts.checked=<n> accounts.found=0 homes.checked=<n> homes.found=0
```

`sessions` is 0 in the default `counts-only` mode, which carries no session names.

### Every code, and what to do

| Code | Meaning | What to do |
|---|---|---|
| `verdict=pass` / `fail` | the sender built a valid snapshot, signed it and verified its own signature (`pass`), or could not | on `fail` read `schema` and `signature` below |
| `schema=valid` | the snapshot passed the format's validator | |
| `schema=invalid code=<c>` | the validator refused the snapshot for the rule `<c>` (the rule's name, from the format's closed list) | the assembly broke a rule of the format: report the code; nothing was signed or kept |
| `schema=oversize` | the snapshot is over 64 KiB | too many units, sessions or peers for the format's limit: reduce what is reported |
| `schema=not-built` (with `signature=not-made size=0`) | the sender failed before it had a snapshot; the text of the failure is deliberately not written | a defect of the sender: report it with `systemctl status fleet-status-send` (no value is in it) |
| `signature=verified` | the sender verified its own signature with the throwaway key | |
| `signature=unverified` | the signature did not verify | `openssl` did not behave as expected on this machine: report it |
| `signature=failed` | the throwaway key could not be made or used (`openssl` missing, runtime directory not writable) | check the sender's runtime directory and `openssl` |
| `signature=not-made` | the snapshot was refused before signing | see `schema` |
| `wireguard=` / `services=` / `tern=` `ok` / `stale` / `error` | the section's status in the snapshot; `stale` is a fragment older than the freshness window | `error`: see `error.<stage>.<reason>`; `stale`: a collector did not run in time |
| `error.collect.timeout` | the collector's own child or the unit's start timeout ran out (a hung daemon) | check the daemon the collector asks |
| `error.collect.exit-failure` | the collector's unit failed (for the Tern collectors on the real machine: the binary under the sandbox, the memory write-execute rule or the system-call filter) | `journalctl -u fleet-status-tern-<id>`; record the outcome (below) |
| `error.collect.unavailable` | the collector ran and said it had no answer (the daemon's socket is missing or it answered malformed) | check that the daemon runs as that account and that `environment` names its socket |
| `error.collect.no-output` | no fragment was found | the unit did not run, or its output file is missing |
| `error.handoff.*` | the sender refused a fragment (`oversize`, `not-regular-file`, `invalid`, `unknown-peer-name`) | `unknown-peer-name`: a peer the table does not name reached a named field; add it to `peerTable` |
| `the sender's latest run did not succeed (result …)` / `no rehearsal line is newer than the sender's latest start` / `older than 300 s` / `a sender run is in progress` / `has not run since the machine started` | the latest run of the sender unit timed out, failed, wrote no line, or is too old to speak for the machine now | `systemctl status fleet-status-send` and `journalctl -u fleet-status-send` for that run (they carry no value); then wait for the next timer run and read again |
| `the leak check has not reported` / `did not end normally` / `is still running` | the leak check did not run after the latest sender run, or ended abnormally | `systemctl status fleet-status-leak-check`; read again after the next run |
| `userunits.read` below `userunits` | the unit that reads user units could not read some or all (`unknown` states): the account's user manager is not running, or its socket is absent | `systemctl --user -M <account>@ status`; the units come out `unknown`, never absent |
| `result=pass` / `fail` / `error` | the leak check found nothing / found something / could not decide | on `fail` see the class below; on `error` see `error=` |
| `<class>.found=<n>` (`keys`, `endpoints`, `addresses`, `accounts`, `homes`) | `<n>` items of that class are in the snapshot in a form the check covers (below) | **a real finding**: a secret or an inventory item reached a label. Find which field carries it (the check never prints the item) and fix the source before normal operation |
| `error=inventory` | the tunnel's output (`wg show all ...`) did not fit the grammar, or could not be read | report the class of the failing row, not its content |
| `error=snapshot` | no snapshot, or it is not a document | the sender did not pass (see its line) |
| `error=config` | the unit's configuration is unreadable | rebuild |
| `error=internal` | any other failure of the check; no detail is written | report it |
| `snapshot=absent` | the check found no snapshot (the sender did not run or did not pass) | see the sender's line |

### What the leak check covers, and what a PASS therefore claims

It reads what the machine knows must never appear: the tunnel's peer keys and its own key (`wg show all peers` and `public-key`), their endpoints and allowed addresses, the keys, overlay addresses and endpoint host of the configuration, and the collectors' accounts and home directories. It searches the **free-text fields of the snapshot**: every field the published schema types as a `label`, except the unit ids. That is the interface names, the peer names, the daemon's `version`, the session names, the clients' `window` (a word the daemon chooses) and the clients' peer names. It never searches a key of the document, a status word, or an id the module itself declares (the host, the Tern hosts and the units: a unit called `example-user-unit` must not make an account called `example-user` a leak). The list is derived from the schema, not kept by hand: a test walks the published schema and fails when a field is neither searched nor deliberately exempted, so a new free-text field cannot be left out.

| Transformation | Covered? |
|---|---|
| the item as written | yes |
| the item as the label filter writes it (every character a label cannot carry becomes `_`: a key's `/` and `=`, a path's `/`) | yes, and the first 48 characters of that |
| upper and lower case | yes (both sides are lower-cased) |
| a key with and without its `=` padding | yes |
| an address in its compressed and exploded spelling | yes |
| a link-local endpoint with its interface (`%name`) | yes (the scope is not part of the address) |
| a short item (under 12 characters, an account's name) | only as a whole word: `ok` is not found inside `token` |
| an item inside a longer run of letters (a long item) | yes, for items of 12 characters or more |
| an item split over two fields, or over a word boundary | **no** |
| part of an item (a prefix of a key, a few octets of an address, a parent directory of a home) | **no** |
| other encodings (hex, base64 of the item, URL escapes) | **no** |
| an address inside an allowed range other than the range's own network address | **no** |
| a field that is not free text: the schema's own vocabulary, the state words systemd supplies, the ids the module declares (host, Tern hosts, units) | **no** (they carry no text a daemon chooses) |

A PASS says: none of the items listed, in the forms marked yes, is in those fields of this snapshot. It says nothing more.

### What the sender can reach, in rehearsal and in normal operation

The sender only assembles fragments, validates, signs and (in normal operation) posts. It does not read a unit state, so it never needs the service manager nor the system bus: the bus socket is masked for it in **both** modes (`/run/dbus`, `/run/systemd/private`, ignored when absent). The **Nix daemon's socket** (`/nix/var/nix/daemon-socket`) is masked for it in both modes too: the daemon fetches addresses, so a requested address could carry data out.

In **normal operation** the sender keeps exactly what it needs to post: IPv4 and IPv6 sockets (link-local, multicast and `denyAddresses` refused), and the name-service and resolver sockets, because it resolves the endpoint's host name; `AF_UNIX` is therefore allowed, and the journal's socket is inherited.

In **rehearsal** nothing on a network is reachable: no address family but the local sockets, no address, and a **network namespace of its own** (`PrivateNetwork=true`), which also cuts every abstract socket (they belong to a network namespace); filesystem sockets such as the journal's are not affected. A name lookup from the sandbox would make the name-service cache or the resolver send a DNS query, so those sockets are masked too (`/run/nscd`, `/run/systemd/resolve`, `/var/lib/sss`; a path that does not exist is ignored).

The virtual-machine test runs on a machine that has the resolver (`systemd-resolved`), the name-service cache and the Nix daemon, and shows from inside the sender's own sandbox, each with its control (outside the sandbox, or with that one protection lifted), that none of these routes works:

- a lookup through the name-service socket, a lookup through the resolver's own socket, and a call to the resolver over the system bus (`org.freedesktop.resolve1`): none produces a DNS query;
- a connection to the Nix daemon's socket;
- a connection to an abstract socket;
- a TCP connection (the address-family filter, the address rule and the private network namespace each alone are enough).

**Sockets that remain reachable for the rehearsing sender, and why each is harmless or needed** (the enumeration was made from inside the real unit, with only its command replaced):

| Socket | Why it is reachable | Why that is harmless or needed |
|---|---|---|
| the journal's | the sender writes its one line there | needed; the result command filters on the journal's own trusted unit field, so a forged line naming another unit is not returned |
| the service manager's notify socket | systemd provides it to every service | datagrams from a process that is not the service's main process are ignored |
| the user database's (`userdb`) | name lookups of the dynamic user | answers local account information only |
| the hostname service's (varlink) | the machine's name lookups | answers local information only |
| other `systemd` varlink services (login, import, credentials, manager, machine, factory reset, metrics) | they listen on filesystem sockets | answer local information or refuse by authorisation (for instance `Import.Pull` is refused with "permission denied"); not exhaustively probed |
| the DHCP client's unprivileged socket, if one runs | a filesystem socket of the machine | answers status only |

Any other filesystem socket of the machine is likewise reachable and **not enumerated**: the sender runs only this repository's code and never opens a socket of its own.

**What rehearsal does not prevent.** The leak check, which runs only in rehearsal, holds `CAP_NET_ADMIN` to read the tunnel, and that capability also writes it: from inside the real unit it set a peer's endpoint to an address and a port of its choosing (the kernel then sent handshake packets there) and added an address and a route to the tunnel. Everything of that kind persists after the unit ends. Two facts bound it: the unit runs only this repository's code, and only in rehearsal; and the tunnel collector holds the same capability in normal operation. It cannot be avoided with this capability. (Issue: remove the capability from the leak check by having the tunnel collector hand it the raw inventory.)

### From rehearsal to normal operation

1. Create the signing key on the machine, outside the repository and the store, in a directory of its own at least two levels deep; register its public half with the site.
2. Set `endpoint`, `keyId` and `signingKeyFile`, and set `rehearsal = false` (or remove it); rebuild and switch.
3. The next run signs with that key and posts. A missing key is reported once per run as `evt=fleet.collector.terminal stage=sign reason=key-missing section=sender`; a refused post as `stage=send reason=rejected`.
4. The leak check and `fleet-status-rehearsal-result` are gone with rehearsal.

### What only the real machine can show

Everything the virtual-machine test and the checks can prove is proved there (below). These items cannot be shown without the real machine, and each is tied to the line that shows it:

| What | Shown by |
|---|---|
| The real Tern binary runs under `MemoryDenyWriteExecute` and the `@system-service` filter | `tern=ok` and `hosts` equal to the number of hosts; otherwise `error.collect.exit-failure` or `error.collect.unavailable`. Record the outcome here, or drop the setting from the Tern collectors with the reason |
| The real user manager supplies the declared user units, and the real binary needs nothing of its runtime directory | `userunits.read` equals `userunits`; and `tern=ok` (the workspace program's unit no longer sees `/run/user/<uid>`: if the binary needs a socket there, it fails with `error.collect.unavailable`) |
| The tunnel collector reads the real interfaces and names the peers | `wireguard=ok`, `interfaces` and `peers` match the table |
| The snapshot of the real machine is complete and valid | `schema=valid`, `size` below the 64 KiB limit, `errors=0` |
| The real inventory is not in the snapshot, in the forms covered | `result=pass` and every `found=0` on the real tunnel's keys, endpoints and allowed addresses and the real accounts and home directories; `error=inventory` means the real `wg show` output did not fit the grammar |
| The sender needs no network in rehearsal on the real machine, and starts with the name-service socket hidden | `verdict=pass signature=verified` |
| The masks over the key's directory do not stop the unit from starting | the sender runs at all in rehearsal with the configured `signingKeyFile` set |
| Name resolution of the real endpoint, the `SetCredential=` default with an absent key, and the real key | only normal operation shows these: the first normal run's `stage=send reason=network` (resolution) or `stage=sign reason=key-missing` |

### The virtual-machine test

`nix build .#rehearsal-vm-test` boots two guests with the module in rehearsal mode (the first with the default `counts-only` mode, the second with `names`), a synthetic tunnel interface (documentation addresses, repeated-byte keys), a stub workspace program, accounts (one with a user manager and a user unit), a resolver that logs the names it is asked, and a secrets directory. Every probe runs inside the sandbox of the real unit: the unit's whole `[Service]` section is given to a transient unit, minus its command, output file and runtime directory (and a control drops the property under test to show the probe works without it). It asserts from the journal and from those sandboxes:

- a passing rehearsal in the default mode; a hung collector (its section is an error, the rest intact); a planted leak (a peer named like a key) caught by class and count; a collector whose unit start timeout is shorter than its child's, whose unit result is `timeout` and which the sender reports as `collect.timeout` (in a guest where starting the program takes longer than that on its own: the check shows the classification of the unit's result, not that the hang caused it);
- the sender cannot open a network connection (address-family filter and address rule each alone and together), and a name lookup from its sandbox produces no query;
- the tunnel collector cannot open a network connection yet reads the tunnel, and cannot read the secrets directory; the sender can read neither;
- the leak check cannot read a file only root can read, cannot write outside its runtime directory, has no network and cannot see the secrets directory;
- the unit that runs the workspace program cannot start a user unit, and neither it nor the unit that reads the user units sees a home directory; the latter reads the user units through its one socket and sees nothing else of the runtime directory.

It is a package, not a check, because it needs a machine that can run virtual machines: `nix flake check` only evaluates it (`vm-test-evaluates`). It does not close work item W16 and is not presented as doing so. W16's own change still owes: a guest in normal mode with a stub HTTPS receiver that verifies the signature against the published vectors (nothing is sent in rehearsal; the signed bytes are checked against the vectors by the `sender` check, and the rehearsal verifies its own signature), and each hardening setting kept after the real Tern run exercised against the real binary.

## Maintaining

Changing the format: edit `tools/make_fixtures.py` and the schema, run `python tools/make_fixtures.py`, then `tools/published-hash --write`, add an entry to `CHANGELOG.md`, and publish a new tag `format-vN` (a breaking change is a new schema version). Refreshing the vectors: see `vectors/SOURCE`.
