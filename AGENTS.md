# Rules of this repository

This repository is public.

## What must never be committed

- A key, token or secret of any kind, a private key most of all. The signing key reaches the module as a file path set by the machine's configuration.
- A real machine name, host name, address (IPv4, IPv6, MAC), public key, user name, home path or session name. Test data is synthetic and says so: names such as `host-a` and `peer-1`, addresses from the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
- Output captured from a real machine, even trimmed.

A check of the repository scans for these and fails on a match. The one allowance: `vectors/socle-ingest-v1.json` is published test material (its own `notice` says so) and holds the public halves of a throwaway key pair whose private half was discarded; the scan accepts key-shaped values in that file only while the `notice` stands, and anywhere else only a placeholder whose 32 bytes are all equal.

## How work is done

- One change, one pull request against `main`, with what changed, how it was verified, and what a consumer (a machine's configuration, or the receiving site) must do.
- Commit messages, comments and pull requests are technical: the problem, the behaviour chosen, the constraints, the evidence.
- No time or effort estimates anywhere.
- The snapshot format is versioned. A change that a receiver could notice changes the version and is described in `CHANGELOG.md` with the action for the receiver.
- The module's options are its interface: a machine's configuration sets options and nothing else. No option has a default that names a real machine or address.
- Every unit is sandboxed and bounded in time; a unit that can read privileged facts cannot reach the network, and the unit that reaches the network cannot read them.
- Verification: the checks run on GitHub-hosted machines on every pull request and on `main` (`.github/workflows/check.yml`: `nix flake check` and the virtual-machine test, on fresh machines where nothing is cached). A pull request is merged only when both jobs are green. By hand, the same are `nix flake check` and `nix build .#rehearsal-vm-test` from a clean clone; the virtual-machine test needs about 5 GiB of free memory and, to be quick, hardware virtualisation. A pull request states how it was verified.
