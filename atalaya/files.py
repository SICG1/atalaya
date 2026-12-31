"""Watch files: say which ones appear, change or disappear."""
import fnmatch
import hashlib
import json
import os
import stat
from pathlib import Path

SKIPPED = "skipped"
BIG = 200 * 1024 * 1024       # a bigger file is compared by size and date


def _digest(path, info):
    if stat.S_ISLNK(info.st_mode):
        return "link " + os.readlink(path)
    if info.st_size > BIG:
        return f"big {info.st_size} {info.st_mtime_ns}"
    h = hashlib.sha256()
    # The file may have been replaced since it was listed: never follow a link and never wait for a pipe.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with open(fd, "rb") as f:
        while piece := f.read(1 << 20):
            h.update(piece)
    return h.hexdigest()


def _name(path):
    """An attacker may put a line break or broken text in a name so that no rule and no database can read it."""
    return path if path.isprintable() else "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in path)


def _walk(root, ignore, skipped):
    """An attacker may make a path too long or a folder nobody can open: that place is told, and the rest is still watched."""
    folders = [root]
    while folders:
        folder = folders.pop()
        try:
            entries = list(os.scandir(folder))
        except FileNotFoundError:
            continue
        except OSError:
            skipped.append(folder)
            continue
        for e in entries:
            try:
                info = os.lstat(e.path)
            except FileNotFoundError:
                continue
            except OSError:
                skipped.append(e.path)
                continue
            # A pattern for files must not hide a folder: an attacker would call it "a.log" and work inside.
            end = "/" if stat.S_ISDIR(info.st_mode) else ""
            if any(fnmatch.fnmatch(e.path.replace(os.sep, "/") + end, p) or fnmatch.fnmatch(e.name + end, p)
                   for p in ignore if p.endswith("/") == bool(end)):
                continue
            if end:
                folders.append(e.path)
            elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                yield e.path, info


def look(root, before, ignore=()):
    """Compare a folder with what was there. Returns the changes and what is there now."""
    root = str(Path(root))
    if not os.path.isdir(root):
        raise FileNotFoundError(f"{root}: no such folder")       # a missing disk is not a thousand deleted files
    now, changes, skipped = {}, [], []
    for real, info in _walk(root, ignore, skipped):
        path = _name(real)
        mark = [info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
        old = before.get(path)
        if old and old[0] == mark:
            now[path] = old
            continue
        try:
            now[path] = [mark, _digest(real, info)]
        except FileNotFoundError:
            continue
        except OSError:
            now[path] = [mark, "unreadable"]
        if old is None:
            changes.append(("added", path, stat.filemode(info.st_mode)))
        elif old[1] != now[path][1]:
            changes.append(("changed", path, f"{old[1][:16]} > {now[path][1][:16]}"))
        elif old[0][4:] != mark[4:]:
            was, uid, gid = old[0][4:]
            changes.append(("permissions", path, f"{stat.filemode(was)} {uid}:{gid} > "
                                                 f"{stat.filemode(info.st_mode)} {info.st_uid}:{info.st_gid}"))
    for real in skipped:
        place = _name(real) + "/"
        now |= {p: m for p, m in before.items() if p.startswith(_name(real) + os.sep) and p != place}     # nobody knows if they are gone
        now[place] = [[], SKIPPED]
        if place not in before:
            changes.append(("unreadable", place, ""))
    changes += [("deleted", path, "") for path, mark in before.items() if path not in now and mark[1] != SKIPPED]
    return changes, now


class Watched:
    def __init__(self, store, roots, ignore=()):
        self.store, self.ignore = store, tuple(ignore)
        self.roots = [os.path.abspath(r) for r in roots]

    def changes(self, root):
        """How many files there are and what changed. The first look only learns what is there."""
        before = {r["path"]: json.loads(r["mark"]) for r in self.store.files(root)}
        first = not self.store.read_until("files:" + root)
        found, now = look(root, before, self.ignore)
        new = {p: json.dumps(m) for p, m in now.items() if before.get(p) != m}
        self.store.save_files(root, new, [p for p in before if p not in now])
        return len(now), [] if first else found
