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

      packages = forAllSystems (
        pkgs:
        rec {
          fleet-reporter = pkgs.callPackage ./nix/package.nix { };
          default = fleet-reporter;
        }
        # The owner's procedure against a real service manager in a virtual machine. It is a package, not a check:
        # it needs hardware virtualisation to finish in reasonable time (`nix build .#owner-procedure-vm-test`).
        // nixpkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          owner-procedure-vm-test = import ./nix/vm-test.nix { inherit self pkgs nixpkgs; };
        }
      );

      checks = forAllSystems (pkgs: import ./nix/checks.nix { inherit self pkgs; });
      formatter = forAllSystems (pkgs: import ./nix/formatter.nix { inherit pkgs; });
    };
}
