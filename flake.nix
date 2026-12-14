{
  description = "Declarative tailnet management without state files";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs, ... }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.buildGoModule rec {
          pname = "taildef";
          version = self.shortRev or self.dirtyShortRev or "dev";
          src = self;
          # Update this hash whenever go.mod or go.sum changes.
          vendorHash = "sha256-SEU8EO8wdWpJiC9yIjcS1IgWrMIdZCpSZeEOeJxsWyE=";
          subPackages = [ "cmd/taildef" ];
          ldflags = [ "-X github.com/toqoz/taildef/internal/cli.version=${version}" ];
          meta = {
            description = "Declarative tailnet management without state files";
            homepage = "https://github.com/toqoz/taildef";
            license = pkgs.lib.licenses.bsd3;
            mainProgram = "taildef";
          };
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.gopls
          ];
        };
      });
    };
}
