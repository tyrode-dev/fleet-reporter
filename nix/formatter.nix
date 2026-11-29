# `nix fmt` formats the Nix and Python files of the repository.
{ pkgs }:
pkgs.writeShellApplication {
  name = "fleet-reporter-fmt";
  runtimeInputs = [
    pkgs.nixfmt
    pkgs.ruff
    pkgs.git
  ];
  text = ''
    root=$(git rev-parse --show-toplevel)
    cd "$root"
    git ls-files -z '*.nix' | xargs -0 nixfmt
    ruff format .
  '';
}
