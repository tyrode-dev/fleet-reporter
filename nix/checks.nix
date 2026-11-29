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

  # Every test file belongs to exactly one check; `test-coverage` fails when one belongs to none, or when a check
  # names a file that does not exist, so a test cannot be added without the merge gate running it.
  testFiles = {
    format = [ "test_format.py" ];
    sender = [
      "test_children.py"
      "test_collectors.py"
      "test_fragments.py"
      "test_labels.py"
      "test_sender.py"
      "test_tools.py"
    ];
    hardening = [ "test_hardening.py" ];
    scan = [ "test_scan.py" ];
    module = [ "test_module.py" ];
  };
  runAll = name: pkgs.lib.concatMapStrings (f: unittest f) testFiles.${name};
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
  format = check "format" [ python ] (runAll "format");

  # Assembly and signing against the fixtures; hostile fragments; terminal events; settle-once; the published signature vectors; the leak check.
  sender = check "sender" ([ python ] ++ tools) ''
    ${runAll "sender"}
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
        python3 -B -m unittest discover -s tests -p '${builtins.head testFiles.hardening}' -v 2>&1 | tee hardening.log
        # A skipped probe is unverified, not passed.
        if grep -q skipped hardening.log; then
          echo "a hardening probe was skipped"
          exit 1
        fi
      '';

  # The scan AGENTS.md promises, run on the repository, and its test on planted examples.
  scan = check "scan" [ python ] ''
    python3 -B tools/scan.py .
    ${runAll "scan"}
  '';

  # Every tests/test_*.py is run by some check, and every file a check names exists.
  test-coverage =
    let
      named = pkgs.lib.concatLists (builtins.attrValues testFiles);
    in
    check "test-coverage" [ pkgs.coreutils pkgs.diffutils ] ''
      printf '%s\n' ${pkgs.lib.escapeShellArgs named} | sort > named.txt
      ( cd tests && ls test_*.py ) | sort > present.txt
      if ! diff named.txt present.txt; then
        echo "tests/test_*.py and the files the checks run differ (left: named by a check, right: present)"
        exit 1
      fi
      # The guard itself: a test file no check names must be found.
      touch tests/test_unnamed.py
      ( cd tests && ls test_*.py ) | sort > present2.txt
      if diff -q named.txt present2.txt >/dev/null; then
        echo "the coverage guard did not notice an unnamed test file"
        exit 1
      fi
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
      ${runAll "module"}
    '';

  style = check "style" [ pkgs.ruff pkgs.nixfmt pkgs.findutils pkgs.shellcheck ] ''
    shellcheck tools/published-hash
    ruff format --check .
    ruff check .
    nixfmt --check $(find . -name '*.nix')
  '';
}

# The virtual-machine test of the owner's procedure is not built here (it needs hardware virtualisation); this
# only evaluates it, so an error in it is found by `nix flake check` on every machine.
//
  pkgs.lib.optionalAttrs (self.packages.${pkgs.stdenv.hostPlatform.system} ? owner-procedure-vm-test)
    {
      vm-test-evaluates = pkgs.runCommand "fleet-reporter-check-vm-test-evaluates" {
        drv =
          builtins.unsafeDiscardStringContext
            self.packages.${pkgs.stdenv.hostPlatform.system}.owner-procedure-vm-test.drvPath;
      } "echo \"$drv\" > $out";
    }
