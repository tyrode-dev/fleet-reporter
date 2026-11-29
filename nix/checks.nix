# Every check runs under `nix flake check` with no network and no machine.
{ self, pkgs }:
let
  python = pkgs.python3.withPackages (p: [ p.jsonschema ]);
  # The repository as the flake sees it: tracked files only.
  src = self;

  check =
    name: nativeBuildInputs: script:
    pkgs.runCommand "fleet-reporter-check-${name}" { inherit nativeBuildInputs; } ''
      cp -r ${src} source
      chmod -R u+w source
      cd source
      ${script}
      touch $out
    '';

  # The tools the programs run: the same ones the module points the units at.
  tools = [
    pkgs.openssl.bin
    pkgs.curl.bin
    pkgs.coreutils
    pkgs.wireguard-tools
  ];

  unittest = files: ''
    python3 -B -m unittest discover -s tests -p '${files}' -v
  '';
in
{
  # The published schema and fixtures hash to the recorded value; the vectors are the recorded copy.
  published-hash = check "published-hash" [ pkgs.bash pkgs.coreutils pkgs.findutils pkgs.gnugrep ] ''
    bash tools/published-hash --check
    sha256sum --check --strict vectors/SHA256SUMS

    # It must also fail when a published file differs, when one is added and when one is removed.
    for change in 'echo " " >> fixtures/v1/valid/full-names.json' \
                  'touch fixtures/v1/valid/added.json' \
                  'touch "fixtures/v1/valid/added file.json"' \
                  'rm fixtures/v1/invalid/not-json.json' \
                  'echo " " >> schema/fleet-status-v1.schema.json'; do
      rm -rf ../tampered && cp -r . ../tampered
      (cd ../tampered && eval "$change" && ! bash tools/published-hash --check 2>/dev/null) \
        || { echo "the hash check did not fail after: $change"; exit 1; }
    done
    cp -r . ../tampered-vectors
    (cd ../tampered-vectors && echo " " >> vectors/socle-ingest-v1.json && ! sha256sum --check --strict vectors/SHA256SUMS 2>/dev/null) \
      || { echo "the vectors hash check did not fail"; exit 1; }
  '';

  # The reference validator against the published fixtures, and the schema file against both.
  format = check "format" [ python ] (unittest "test_format.py");

  # Assembly and signing against the fixtures; hostile fragments; terminal events; settle-once; the published signature vectors; the leak check.
  sender = check "sender" ([ python ] ++ tools) ''
    ${unittest "test_children.py"}
    ${unittest "test_collectors.py"}
    ${unittest "test_sender.py"}
    ${unittest "test_tools.py"}
  '';

  # MemoryDenyWriteExecute and the system-call filter against the programs of this repository.
  hardening =
    check "hardening"
      (
        [
          python
          pkgs.strace
          pkgs.systemd
        ]
        ++ tools
      )
      ''
        python3 -B -m unittest discover -s tests -p 'test_hardening.py' -v 2>&1 | tee hardening.log
        # A skipped probe is unverified, not passed.
        if grep -q skipped hardening.log; then
          echo "a hardening probe was skipped"
          exit 1
        fi
      '';

  # The scan AGENTS.md promises, run on the repository, and its test on planted examples.
  scan = check "scan" [ python ] ''
    python3 -B tools/scan.py .
    ${unittest "test_scan.py"}
  '';

  # The module evaluates, and what it declares is what the specification says.
  module =
    let
      report = import ./module-report.nix {
        inherit self pkgs;
        inherit (self.inputs) nixpkgs;
      };
    in
    check "module" [ python ] ''
      export MODULE_REPORT=${pkgs.writeText "module-report.json" (builtins.toJSON report)}
      ${unittest "test_module.py"}
    '';

  style = check "style" [ pkgs.ruff pkgs.nixfmt pkgs.findutils pkgs.shellcheck ] ''
    shellcheck tools/published-hash
    ruff format --check .
    ruff check .
    nixfmt --check $(find . -name '*.nix')
  '';
}
