# fleet-reporter

A small program that runs on one machine of a fleet and reports the fleet's state (devices, tunnels, Tern hosts and sessions, services) to an administration site, as a signed snapshot sent at a fixed interval. It is published as a NixOS module.

**Status:** the snapshot format and its test data are published (tag `format-v1-rev2`); the program and the module follow.

## What lives here, and what does not

| Here | Not here |
|---|---|
| The program: its collector units, the timer, the sender, their sandboxing | Which machines report, and where to |
| The NixOS module and its options | The values of those options |
| The snapshot format, versioned, with test data | The signing key |
| The checks: format, test data | Any real machine name, address, key, user name or path |

A machine's configuration pins this repository, enables the module and sets its options. The site that receives the snapshots pins the same repository for the format and the test data.

See [`AGENTS.md`](AGENTS.md) for the rules of the repository.

## The snapshot format

`socle.fleet-status/v1` is defined by files in this repository, published at a tag (`format-v1-rev2` for the current revision):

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
git clone --depth 1 --branch format-v1-rev2 https://github.com/tyrode-dev/fleet-reporter.git /tmp/reporter
git -C /tmp/reporter rev-parse HEAD                  # record: the commit the tag points at
mkdir -p vendor/fleet-reporter && cp -r /tmp/reporter/schema /tmp/reporter/fixtures vendor/fleet-reporter/
cat /tmp/reporter/fixtures/v1/RECORDED_HASH         # record: the digest
```

The same files are available without a clone at `https://raw.githubusercontent.com/tyrode-dev/fleet-reporter/format-v1-rev2/<path>`.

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

The site's check compares that digest with the one it recorded and fails when they differ, then reads `fixtures/v1/manifest.json`: every `valid` file must be accepted by the site's validator, every `invalid` file refused (the file's `code` names the rule). The schema file can be loaded by any JSON Schema 2020-12 validator; it refuses every `invalid` file whose manifest entry says `jsonSchemaRefuses: true`, and the rest need the consistency rules, which the site implements (see `format.py`, one function per rule). A change that a receiver could notice is a new tag and an entry in `CHANGELOG.md`.

## Checks

`nix flake check` from a clean clone runs every check; no network and no machine is needed once the inputs are in the store.
