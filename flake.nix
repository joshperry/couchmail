{
  description = "Couchmail — mail management for postfix and dovecot with a web UI";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.05";
    flake-parts.url = "github:hercules-ci/flake-parts";
  };

  outputs = inputs@{ self, nixpkgs, flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [ "x86_64-linux" "aarch64-linux" ];

      perSystem = { pkgs, system, ... }: {
        packages = {
          couchmail = pkgs.callPackage ./nix/bridge.nix { };
          couchmail-ui = pkgs.callPackage ./nix/ui.nix { };
          default = self.packages.${system}.couchmail;
        };
        checks.vm = import ./nix/test.nix self { inherit pkgs; };
        checks.unit = pkgs.runCommand "couchmail-unit-tests" { nativeBuildInputs = [ pkgs.nodejs ]; } ''
          cd ${self.packages.${system}.couchmail}/lib/couchmail
          node --test *.test.js
          touch $out
        '';
      };

      flake = {
        nixosModules.default = import ./nix/module.nix self;
      };
    };
}
