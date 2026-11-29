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

  unittest = files: ''
    python3 -B -m unittest discover -s tests -p '${files}' -v
  '';
in
{
  # The published schema and fixtures hash to the recorded value.
  published-hash = check "published-hash" [ pkgs.bash pkgs.coreutils pkgs.findutils pkgs.gnugrep ] ''
    bash tools/published-hash --check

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
  '';

  # The reference validator against the published fixtures, and the schema file against both.
  format = check "format" [ python ] (unittest "test_format.py");

  style = check "style" [ pkgs.ruff pkgs.nixfmt pkgs.findutils pkgs.shellcheck ] ''
    shellcheck tools/published-hash
    ruff format --check .
    ruff check .
    nixfmt --check $(find . -name '*.nix')
  '';
}
