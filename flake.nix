{
  description = "fleet-reporter: reports a machine fleet's state to an administration site as a signed snapshot";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/34ab99075ac4f7e40cf037eef32cb1c360bb85e9";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      nixosModules = rec {
        fleet-status = import ./nix/module.nix;
        default = fleet-status;
      };

      packages = forAllSystems (pkgs: rec {
        fleet-reporter = pkgs.callPackage ./nix/package.nix { };
        default = fleet-reporter;
      });

      checks = forAllSystems (pkgs: import ./nix/checks.nix { inherit self pkgs; });
      formatter = forAllSystems (pkgs: import ./nix/formatter.nix { inherit pkgs; });
    };
}
