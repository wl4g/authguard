"""Compute the shared stable version for images, the Helm chart and the Git tag."""

import argparse
import re
import subprocess


STABLE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def versions(*tag_options: str) -> list[tuple[int, ...]]:
    tags = subprocess.check_output(["git", "tag", *tag_options], text=True).splitlines()
    return [
        tuple(map(int, match.groups()))
        for tag in tags
        if (match := STABLE_TAG.fullmatch(tag))
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bump", choices=("major", "minor", "patch"))
    args = parser.parse_args()

    published = versions("--points-at", "HEAD")
    if published:
        version = max(published)
    else:
        previous = max(versions(), default=(0, 0, 0))
        bump_index = ("major", "minor", "patch").index(args.bump)
        version = (
            *previous[:bump_index],
            previous[bump_index] + 1,
            *((0,) * (2 - bump_index)),
        )
    value = ".".join(map(str, version))
    print(f"version={value}\ntag=v{value}\npublished={str(bool(published)).lower()}")


if __name__ == "__main__":
    main()
