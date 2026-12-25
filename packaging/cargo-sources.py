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
    git_source_configs = {}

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
            qs = parse_qs(parsed.query)
            rev_param = qs.get("rev", [""])[0]
            fragment = parsed.fragment
            if fragment and rev_param and not fragment.startswith(rev_param):
                print(
                    f"error: mismatched git rev ({rev_param}) and commit fragment ({fragment}) "
                    f"for {name} {version}",
                    file=sys.stderr,
                )
                return 1
            commit = fragment or rev_param
            if not commit:
                print(
                    f"error: git dependency {name} {version} ({src}) is missing a pinned commit",
                    file=sys.stderr,
                )
                return 1
            repo_key = (repo_url, commit)
            repo_slug = Path(parsed.path).name.removesuffix(".git")
            if repo_key not in git_repos:
                dest = f"{VENDOR}/git-{repo_slug}-{commit[:12]}"
                git_repos[repo_key] = dest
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
            if "rev" in qs:
                selector = ("rev", qs["rev"][0])
            elif "branch" in qs:
                selector = ("branch", qs["branch"][0])
            elif "tag" in qs:
                selector = ("tag", qs["tag"][0])
            else:
                selector = ("rev", commit)
            git_source_configs[(repo_url, selector[0], selector[1])] = (repo_slug, commit)
        elif src is not None:
            print(
                f"error: unsupported non-local dependency source without checksum for "
                f"{name} {version}: {src}",
                file=sys.stderr,
            )
            return 1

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
    used_source_names = set()
    for (repo_url, ref_kind, ref_val), (_repo_slug, commit) in sorted(
        git_source_configs.items()
    ):
        source_name = f"git+{repo_url}?{ref_kind}={ref_val}"
        if source_name in used_source_names:
            source_name = f"{source_name}#{commit}"
        used_source_names.add(source_name)
        config_lines.append(f'[source.{json.dumps(source_name)}]')
        config_lines.append(f'git = {json.dumps(repo_url)}')
        config_lines.append(f'{ref_kind} = {json.dumps(ref_val)}')
        config_lines.append('replace-with = "vendored-sources"')
        config_lines.append("")

    config_lines.extend(
        [
            "[source.vendored-sources]",
            f'directory = "{VENDOR}"',
            "",
        ]
    )

    config_toml = "\n".join(config_lines)
    # Fail loudly if generated Cargo config is not valid TOML (e.g. duplicate headers).
    tomllib.loads(config_toml)

    sources.append(
        {
            "type": "inline",
            "contents": config_toml,
            "dest": "cargo",
            "dest-filename": "config.toml",
        }
    )

    json.dump(sources, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
