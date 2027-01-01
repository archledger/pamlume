# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the links embedded in the generated crate overview."""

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

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href") or ""
        guide = re.fullmatch(r"https://github\.com/archledger/pamlume/blob/[0-9a-f]{40}/(.+)", href)
        if guide:
            self.guides.add(guide[1])
        link = urlsplit(href)
        if link.scheme or link.netloc or not link.path:
            return
        path = unquote(link.path)
        if not (self.page.parent / path).exists():
            self.missing.add(path)


if __name__ == "__main__":
    page = Path(sys.argv[1])
    overview = Overview(page)
    overview.feed(page.read_text(encoding="utf-8"))
    overview.close()
    if overview.missing:
        sys.exit("Missing rustdoc targets: " + ", ".join(sorted(overview.missing)))
    required = {
        "docs/backends.md", "docs/releasing.md",
        "starter/README.md#scripted-authentication-starter",
        "starter/README.md#replay-a-pending-notice",
    }
    if required - overview.guides:
        sys.exit("Missing pinned guides: " + ", ".join(sorted(required - overview.guides)))
