{
  description = "Exitward — Gateway Egress Observability, Domain Control & Agent-Assisted Approval System";

  nixConfig = {
    extra-substituters = [ "https://mengjiangproject.cachix.org" ];
    extra-trusted-public-keys = [
      "mengjiangproject.cachix.org-1:gUqx3YBHzSCW7SBsVsZq1cTfLJX/8cFrcFO97NM4/Lk="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      mkExitward = pkgs:
        pkgs.buildGoModule {
          pname = "exitward";
          version = "0.10.0";
          src = self;

          vendorHash = "sha256-ixjFhCD6ZWK6P2XtGkFfv/nHo+nmVWR2/Uz6PDsWfQU=";

          env.CGO_ENABLED = "0";

          subPackages = [
            "cmd/exitward-server"
            "cmd/exitward-agent"
            "cmd/exitward-cli"
            "cmd/exitward-nft-helper"
          ];

          # subPackages restricts default go test to cmd/...; run full internal test suite explicitly.
          checkPhase = ''
            runHook preCheck
            go test -v ./...
            runHook postCheck
          '';

          meta = with pkgs.lib; {
            description = "Gateway egress observability, domain allowlisting, alerting, and MCP control plane";
            homepage = "https://github.com/bearice/exitward";
            mainProgram = "exitward-server";
            platforms = platforms.unix;
          };
        };
    in
    {
      overlays.default = final: prev: {
        exitward = mkExitward final;
      };

      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkg = mkExitward pkgs;
        in
        {
          default = pkg;
          exitward = pkg;
        });

      checks = forAllSystems (system: {
        exitward = self.packages.${system}.default;
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              gopls
              sqlite
              postgresql
            ];
          };
        });
    };
}
