{
  description = "Pure-Rust Decred desktop wallet with SPV, StakeShuffle privacy, automated staking, and built-in Tor";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    dcroxide = {
      url = "github:jzbz/dcroxide/41d587f52b78d328bf022901171355363a97e9fe";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      dcroxide,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      cargoToml = nixpkgs.lib.importTOML ./Cargo.toml;

      runtimeLibsFor =
        pkgs: with pkgs; [
          fontconfig
          libGL
          libx11
          libxcursor
          libxi
          libxkbcommon
          libxrandr
          vulkan-loader
          wayland
        ];

      mkDcrKoban =
        pkgs:
        let
          inherit (pkgs) lib;
          runtimeLibs = runtimeLibsFor pkgs;
          rustPlatform = pkgs.rustPackages_1_100.rustPlatform;
          dcroxidePkg = dcroxide.packages.${pkgs.stdenv.hostPlatform.system}.dcroxide;
        in
        rustPlatform.buildRustPackage {
          pname = "dcr-koban";
          version = cargoToml.workspace.package.version;
          KOBAN_GIT_HASH = self.shortRev or self.dirtyShortRev or "";

          src = self;
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "dcroxide-base58-0.1.0" = "sha256-Xbqa4oWWa5PtRx1/gzwQ8nJYPAdJruYQBOF6s7QeOOU=";
              "purse-chain-0.1.0" = "sha256-RxA5ANTcAPmKd/9Uzr/06pA2NE4NZ2pmhYoWwV30T6c=";
            };
          };

          cargoBuildFlags = [
            "-p"
            "koban-app"
          ];

          nativeBuildInputs = with pkgs; [
            makeWrapper
            pkg-config
          ];

          buildInputs = [
            pkgs.freetype
            pkgs.sqlite
            pkgs.xz
            pkgs.zstd
          ]
          ++ runtimeLibs;

          postInstall = ''
            install -Dm755 ${dcroxidePkg}/bin/dcroxide $out/bin/dcroxide
            install -Dm644 packaging/linux/pw.dcr.Koban.desktop \
              $out/share/applications/pw.dcr.Koban.desktop
            install -Dm644 packaging/linux/pw.dcr.Koban.metainfo.xml \
              $out/share/metainfo/pw.dcr.Koban.metainfo.xml
            for size in 64 128 256; do
              install -Dm644 "packaging/icons/pw.dcr.Koban-''${size}.png" \
                "$out/share/icons/hicolor/''${size}x''${size}/apps/pw.dcr.Koban.png"
            done
            install -Dm644 packaging/icons/pw.dcr.Koban.svg \
              $out/share/icons/hicolor/scalable/apps/pw.dcr.Koban.svg
          '';

          postFixup = ''
            wrapProgram $out/bin/dcr-koban \
              --suffix LD_LIBRARY_PATH : ${lib.makeLibraryPath runtimeLibs}
          '';

          meta = {
            description = "Pure-Rust Decred desktop wallet with SPV, StakeShuffle privacy, automated staking, and built-in Tor";
            homepage = "https://koban.dcr.pw/";
            license = lib.licenses.isc;
            mainProgram = "dcr-koban";
            platforms = lib.platforms.linux;
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        dcr-koban = mkDcrKoban pkgs;
        default = dcr-koban;
      });

      overlays.default = final: _prev: {
        dcr-koban = mkDcrKoban final;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.dcr-koban ];
          packages = with pkgs; [
            clippy
            rustfmt
          ];
          env.LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibsFor pkgs);
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
