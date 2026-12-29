"""Select PR checks and release impact from the effective change and its commits."""

import argparse
from enum import IntEnum
import os
import re
import subprocess


class Scope(IntEnum):
    DOCS = 0
    MAINTENANCE = 1
    VERIFICATION = 2
    PRODUCT = 3


COMMIT_HEADER = re.compile(r"^([a-z]+)(?:\([^()\n]+\))?(!)?:", re.IGNORECASE)
BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE:", re.MULTILINE)
RELEASE_BUMPS = ("patch", "minor", "major")


def git(*args: str) -> str:
    return os.fsdecode(subprocess.check_output(["git", *args]))


def scope(path: str) -> Scope:
    if path.startswith("docs/") or path.endswith((".md", ".mdx", ".rst")):
        return Scope.DOCS
    if path.startswith((".github/", ".agents/")) or path in {
        ".editorconfig",
        ".gitattributes",
        ".gitignore",
    }:
        return Scope.MAINTENANCE
    if path.startswith("use-cases/") or (
        path.startswith(("src/", "web/")) and "/tests/" in path
    ):
        return Scope.VERIFICATION
    return Scope.PRODUCT


def commit_bump(message: str) -> str:
    header = COMMIT_HEADER.match(message)
    if BREAKING_FOOTER.search(message) or (header and header[2]):
        return "major"
    kind = header[1].lower() if header else ""
    return {"feat": "minor", "refactor": "major"}.get(kind, "patch")


def release_bump(base: str, head: str, product_paths: set[str]) -> str:
    bumps = []
    for commit in git("rev-list", "--no-merges", f"{base}..{head}").splitlines():
        paths = git(
            "diff-tree", "--no-commit-id", "--no-renames", "--name-only", "-r", "-z", commit
        ).split("\0")
        if product_paths.intersection(paths):
            bumps.append(commit_bump(git("show", "-s", "--format=%B", commit)))
    return max(bumps, key=RELEASE_BUMPS.index, default="patch")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()

    base = git("merge-base", args.base, args.head).strip()
    paths = git("diff", "--no-renames", "--name-only", "-z", base, args.head, "--")
    changes = {path: scope(path) for path in paths.split("\0") if path}
    impact = max(changes.values(), default=Scope.DOCS)
    if impact == Scope.DOCS:
        subjects = git("log", "--no-merges", "--format=%s", f"{base}..{args.head}")
        if any(
            header[1].lower() == "ci"
            for subject in subjects.splitlines()
            if (header := COMMIT_HEADER.match(subject))
        ):
            impact = Scope.MAINTENANCE
    modes = {
        Scope.DOCS: "docs",
        Scope.MAINTENANCE: "checks",
        Scope.VERIFICATION: "full",
        Scope.PRODUCT: "full",
    }
    product_paths = {
        path for path, change_scope in changes.items() if change_scope == Scope.PRODUCT
    }
    bump = release_bump(base, args.head, product_paths) if product_paths else "none"
    print(f"ci_mode={modes[impact]}\nrelease_bump={bump}")


if __name__ == "__main__":
    main()
