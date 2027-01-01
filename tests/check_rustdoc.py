# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the links embedded in the generated crate overview."""

import argparse
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


class Overview(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.page = page
        self.missing = set()
        self.guides = set()
        self.ids = set()
        self.fragments = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        if tag != "a":
            return
        href = attrs.get("href") or ""
        guide = re.fullmatch(r"https://github\.com/archledger/pamlume/blob/[0-9a-f]{40}/(.+)", href)
        if guide:
            self.guides.add(guide[1])
        link = urlsplit(href)
        if link.scheme or link.netloc:
            return
        path = unquote(link.path)
        target = self.page.parent / path if path else self.page
        if path and not target.exists():
            self.missing.add(path)
        elif link.fragment and (not path or target.samefile(self.page)):
            self.fragments.add(link.fragment)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("page", type=Path)
    page = parser.parse_args().page
    overview = Overview(page)
    try:
        overview.feed(page.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        sys.exit(f"Cannot check {page}: {error}")
    overview.close()
    for fragment in overview.fragments:
        if fragment not in overview.ids and unquote(fragment) not in overview.ids:
            overview.missing.add("#" + fragment)
    if overview.missing:
        sys.exit("Missing rustdoc targets: " + ", ".join(sorted(overview.missing)))
    required = {
        "docs/backends.md", "docs/releasing.md",
        "starter/README.md#scripted-authentication-starter",
        "starter/README.md#replay-a-pending-notice",
    }
    if required - overview.guides:
        sys.exit("Missing pinned guides: " + ", ".join(sorted(required - overview.guides)))
