#!/usr/bin/env python3
"""Generate cargo-sources.json for the Flatpak build from Cargo.lock.

Flathub builds without network access, so every crate (both crates.io packages
and pinned git dependencies such as dcr-purse and dcroxide) is declared up front
so cargo runs `--offline` against a vendored directory.

    python3 packaging/cargo-sources.py > packaging/cargo-sources.json
"""

import argparse
import json
import sys
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, urlparse

CRATES_IO = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
VENDOR = "cargo/vendor"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Flatpak offline cargo-sources.json from a Cargo.lock"
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "Cargo.lock",
        help="Path to Cargo.lock (defaults to repository root Cargo.lock)",
    )
    args = parser.parse_args()
    lock = tomllib.loads(args.lockfile.read_text())

    sources = []
    vendored = {}
    git_repos = {}

    for package in lock["package"]:
        src = package.get("source")
        checksum = package.get("checksum")
        name, version = package["name"], package["version"]

        if checksum is not None:
            sources.append(
                {
                    "type": "archive",
                    "archive-type": "tar-gzip",
                    "url": CRATES_IO.format(name=name, version=version),
                    "sha256": checksum,
                    "dest": f"{VENDOR}/{name}-{version}",
                }
            )
            vendored[f"{name}-{version}"] = {"package": checksum, "files": {}}
        elif src and src.startswith("git+"):
            # Example: git+https://github.com/jzbz/dcr-purse?rev=<sha>#<sha>
            parsed = urlparse(src[len("git+"):])
            repo_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            commit = parsed.fragment or parse_qs(parsed.query).get("rev", [""])[0]
            if not commit:
                continue
            repo_key = (repo_url, commit)
            if repo_key not in git_repos:
                repo_slug = Path(parsed.path).name.removesuffix(".git")
                dest = f"{VENDOR}/git-{repo_slug}-{commit[:12]}"
                git_repos[repo_key] = (dest, parsed.query)
                sources.append(
                    {
                        "type": "git",
                        "url": repo_url,
                        "commit": commit,
                        "dest": dest,
                    }
                )
                sources.append(
                    {
                        "type": "inline",
                        "contents": json.dumps({"files": {}}),
                        "dest": dest,
                        "dest-filename": ".cargo-checksum.json",
                    }
                )

    for entry, meta in vendored.items():
        sources.append(
            {
                "type": "inline",
                "contents": json.dumps(meta),
                "dest": f"{VENDOR}/{entry}",
                "dest-filename": ".cargo-checksum.json",
            }
        )

    config_lines = [
        "[source.crates-io]",
        'replace-with = "vendored-sources"',
        "",
    ]
    for (repo_url, commit), (dest, query) in sorted(git_repos.items()):
        qs = parse_qs(query)
        config_lines.append(f'[source."git+{repo_url}"]')
        config_lines.append(f'git = "{repo_url}"')
        if "rev" in qs:
            config_lines.append(f'rev = "{qs["rev"][0]}"')
        elif "branch" in qs:
            config_lines.append(f'branch = "{qs["branch"][0]}"')
        elif "tag" in qs:
            config_lines.append(f'tag = "{qs["tag"][0]}"')
        else:
            config_lines.append(f'rev = "{commit}"')
        config_lines.append('replace-with = "vendored-sources"')
        config_lines.append("")

    config_lines.extend(
        [
            "[source.vendored-sources]",
            f'directory = "{VENDOR}"',
            "",
        ]
    )

    sources.append(
        {
            "type": "inline",
            "contents": "\n".join(config_lines),
            "dest": "cargo",
            "dest-filename": "config.toml",
        }
    )

    json.dump(sources, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
