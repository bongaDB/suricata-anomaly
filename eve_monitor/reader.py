"""Stream lines from eve.json in a `tail -f` style.

follow() yields each existing line, then blocks waiting for new lines as
Suricata appends them. It also handles log rotation (file truncated/replaced)
by detecting the inode/size shrinking and reopening.
"""
from __future__ import annotations

import os
import time
from typing import Iterator


def read_existing(path: str) -> Iterator[str]:
    """Yield the lines already present in the file, then stop. Used by tests and
    for a one-shot (non-follow) pass."""
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            yield line


def follow(path: str, poll_interval: float = 0.5, from_start: bool = True) -> Iterator[str]:
    """Yield lines from `path` forever, tail -f style.

    from_start=True replays existing content first (useful for demos/tests);
    set False to only emit newly appended lines.
    """
    while not os.path.exists(path):
        time.sleep(poll_interval)

    fh = open(path, "r", encoding="utf-8")
    try:
        if not from_start:
            fh.seek(0, os.SEEK_END)
        cur_inode = os.fstat(fh.fileno()).st_ino

        while True:
            line = fh.readline()
            if line:
                # Only yield complete lines (ending in newline); hold partials.
                if line.endswith("\n"):
                    yield line
                else:
                    # partial line: rewind so we re-read it once complete
                    fh.seek(fh.tell() - len(line.encode("utf-8")))
                    time.sleep(poll_interval)
                continue

            # No data. Check for rotation: file replaced or truncated.
            time.sleep(poll_interval)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            if st.st_ino != cur_inode or st.st_size < fh.tell():
                fh.close()
                fh = open(path, "r", encoding="utf-8")
                cur_inode = os.fstat(fh.fileno()).st_ino
    finally:
        fh.close()
