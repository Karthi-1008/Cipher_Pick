#!/usr/bin/env python3
"""
CipherPick - lock a folder of files into one password-protected file.

    python cipherpick.py

Pack   : reads every file in a folder (subfolders included, any file type:
         photos, videos, documents, archives, programs...) and writes one
         encrypted model.pkl (or several numbered parts) right next to them.
         You can also choose to pack images only.
Unpack : asks for the packed file and your password, then restores the exact
         original files.

Nothing is decoded, re-encoded or compressed, so every file comes back
byte-for-byte identical. Your original files are never changed or deleted.
Files are streamed in 1 MB chunks, so memory use stays small (a few MB).
"""

from __future__ import annotations

import getpass
import os
import re
import shutil
import stat
import struct
import sys
import time
from collections import namedtuple
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:  # pragma: no cover
    print("\nCipherPick needs one small package. Install it once with:\n")
    print("    pip install cryptography\n")
    if sys.stdin is not None and sys.stdin.isatty():
        input("Press Enter to exit...")
    sys.exit(1)

__version__ = "1.1.0"

# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #

CHUNK = 1024 * 1024          # plaintext bytes per encrypted chunk (1 MB)
TAG = 16                     # AES-GCM authentication tag size
SALT_LEN = 16                # random salt at the start of every part
SCRYPT_N = 2 ** 15           # key-derivation cost (slows down password guessing)

OUT_NAME = "model"           # packed file is saved as model.pkl
OUT_EXT = ".pkl"
TMP_PREFIX = ".cipherpick-tmp-"

IMAGE_EXTS = {
    ".avif", ".jpg", ".jpeg", ".jfif", ".png", ".gif", ".webp", ".bmp", ".dib",
    ".tif", ".tiff", ".heic", ".heif", ".svg", ".ico", ".jp2", ".jxl",
    ".raw", ".dng", ".cr2", ".cr3", ".nef", ".arw", ".orf", ".rw2",
}

RESTORE_DIR = "restored_files"   # default folder name used when unpacking

SHARD_RE = re.compile(
    r"^(?P<stem>.+)-(?P<i>\d{5})-of-(?P<n>\d{5})(?P<ext>\.[^.]*)?$", re.IGNORECASE
)

PackResult = namedtuple("PackResult", "outputs files total_bytes skipped")


class CipherPickError(Exception):
    """Something went wrong in a way we can explain to the user."""


class WrongPassword(CipherPickError):
    """The first block did not decrypt: wrong password or not a CipherPick file."""


class DamagedFile(CipherPickError):
    """A later block did not decrypt: the file is damaged, edited or incomplete."""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def human(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def clock(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


class Progress:
    """A live progress bar with speed and time left."""

    def __init__(self, label: str, total: int):
        self.label = label
        self.total = max(int(total), 1)
        self.done = 0
        self._t0 = time.time()
        self._last = 0.0

    def add(self, n: int) -> None:
        self.done += n
        now = time.time()
        if now - self._last >= 0.1:
            self._last = now
            self._draw()

    def _draw(self) -> None:
        frac = min(self.done / self.total, 1.0)
        elapsed = max(time.time() - self._t0, 1e-6)
        speed = self.done / elapsed
        eta = (self.total - self.done) / speed if speed > 0 and frac < 1 else 0
        left = clock(eta) if (elapsed > 0.5 and frac > 0.005) or frac >= 1 else "--:--"
        cols = shutil.get_terminal_size((90, 20)).columns
        width = max(10, min(36, cols - 62))
        filled = int(width * frac)
        bar = "█" * filled + "░" * (width - filled)
        line = (f"  {self.label} {bar} {frac * 100:5.1f}%  "
                f"{human(speed)}/s  time left {left}")
        sys.stdout.write("\r" + line[: cols - 1].ljust(cols - 1))
        sys.stdout.flush()

    def finish(self) -> None:
        self.done = self.total
        self._draw()
        sys.stdout.write("\n")
        sys.stdout.flush()


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def is_cipherpick_output(name: str) -> bool:
    """True for CipherPick's own output and leftover temp files (never packed)."""
    if name.startswith(TMP_PREFIX):
        return True
    if name.lower() == OUT_NAME + OUT_EXT:
        return True
    m = SHARD_RE.match(name)
    return bool(m and m["stem"].lower() == OUT_NAME and (m["ext"] or "").lower() == OUT_EXT)


def find_files(root: Path, images_only: bool = False) -> list:
    """Every regular file under root (any type), subfolders included, in a stable order.

    CipherPick's own packed files are skipped so they never end up inside
    themselves. Sockets, pipes and device files are skipped as well, because
    reading them could block forever. With images_only=True only image files
    are returned.
    """
    root = Path(root)
    found = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if is_cipherpick_output(name):
                continue
            path = Path(dirpath) / name
            if images_only and path.suffix.lower() not in IMAGE_EXTS:
                continue
            try:
                if not stat.S_ISREG(path.stat().st_mode):
                    continue
            except OSError:
                pass  # e.g. a broken link: keep it so it is reported as skipped
            found.append(path)
    found.sort(key=lambda p: p.relative_to(root).as_posix().lower())
    return found


def find_images(root: Path) -> list:
    """Image files only (kept for backward compatibility)."""
    return find_files(root, images_only=True)


def existing_outputs(folder: Path) -> list:
    """Earlier CipherPick output files sitting in this folder."""
    hits = []
    for p in folder.iterdir():
        if not p.is_file():
            continue
        if p.name.lower() == OUT_NAME + OUT_EXT:
            hits.append(p)
            continue
        m = SHARD_RE.match(p.name)
        if m and m["stem"].lower() == OUT_NAME and (m["ext"] or "").lower() == OUT_EXT:
            hits.append(p)
    return sorted(hits)


def safe_join(dest: Path, rel: str) -> Path:
    """Join a stored path onto dest, refusing anything that escapes dest."""
    target = (dest / rel).resolve()
    if target != dest and dest not in target.parents:
        raise CipherPickError(f"Refusing to write outside the restore folder: {rel}")
    return target


# --------------------------------------------------------------------------- #
# Encrypted stream writer / reader
#
# Layout of every part file:
#     16 bytes  random salt (also makes the key unique per part)
#     then      AES-256-GCM blocks of 1 MB (+16 byte tag), last block may be shorter
# There is no header, magic number or length field, so the file looks like
# random bytes. Inside the encrypted stream, each file is stored as:
#     4 bytes  length of its relative path
#     n bytes  relative path (UTF-8)
#     8 bytes  file size
#     n bytes  the raw file
# and the stream ends with a path length of 0.
# --------------------------------------------------------------------------- #

class PartWriter:
    def __init__(self, folder: Path, password: str, split_bytes: int = 0):
        self.folder = folder
        self.password = password
        self.blocks_per_part = max(1, split_bytes // (CHUNK + TAG)) if split_bytes else None
        self.parts: list = []
        self._buf = bytearray()
        self._fh = None
        self._aes = None
        self._idx = 0

    def _open_part(self) -> None:
        path = self.folder / f"{TMP_PREFIX}{len(self.parts) + 1:05d}"
        salt = os.urandom(SALT_LEN)
        self._aes = AESGCM(derive_key(self.password, salt))
        self._fh = open(path, "wb")
        self._fh.write(salt)
        self.parts.append(path)
        self._idx = 0

    def _emit(self, data: bytes, final: bool) -> None:
        nonce = self._idx.to_bytes(12, "big")
        self._fh.write(self._aes.encrypt(nonce, data, b"\x01" if final else b"\x00"))
        self._idx += 1
        if final:
            self._fh.close()
            self._fh = None

    def write(self, data: bytes) -> None:
        self._buf += data
        # Always keep at least one byte back so we know which block is the last.
        while len(self._buf) > CHUNK:
            block = bytes(self._buf[:CHUNK])
            del self._buf[:CHUNK]
            if self._fh is None:
                self._open_part()
            full = self.blocks_per_part is not None and self._idx + 1 >= self.blocks_per_part
            self._emit(block, final=full)

    def close(self) -> None:
        if self._fh is None:
            self._open_part()
        self._emit(bytes(self._buf), final=True)
        self._buf.clear()

    def abort(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        for p in self.parts:
            try:
                p.unlink()
            except OSError:
                pass


class PartReader:
    def __init__(self, paths, password: str, progress: Progress = None):
        self.paths = list(paths)
        self.password = password
        self.progress = progress
        self._buf = bytearray()
        self._next_part = 0
        self._fh = None
        self._aes = None
        self._idx = 0
        self._left = 0
        self._first = True

    def _fail(self, message: str = "") -> CipherPickError:
        if self._first:
            return WrongPassword("Wrong password, or this is not a CipherPick file.")
        return DamagedFile(message or "A part is damaged, changed, or from a different set.")

    def _open_next(self) -> bool:
        if self._next_part >= len(self.paths):
            return False
        path = self.paths[self._next_part]
        self._next_part += 1
        fh = open(path, "rb")
        size = os.fstat(fh.fileno()).st_size
        salt = fh.read(SALT_LEN)
        if len(salt) < SALT_LEN or size - SALT_LEN < TAG:
            fh.close()
            raise self._fail("A part is too small to be valid.")
        self._fh = fh
        self._aes = AESGCM(derive_key(self.password, salt))
        self._idx = 0
        self._left = size - SALT_LEN
        return True

    def _next_block(self) -> bool:
        if self._fh is None and not self._open_next():
            return False
        n = min(CHUNK + TAG, self._left)
        block = self._fh.read(n)
        if len(block) != n:
            raise self._fail("A part ended unexpectedly.")
        self._left -= n
        final = self._left == 0
        try:
            data = self._aes.decrypt(
                self._idx.to_bytes(12, "big"), block, b"\x01" if final else b"\x00"
            )
        except InvalidTag:
            raise self._fail() from None
        self._idx += 1
        self._first = False
        if self.progress:
            self.progress.add(n)
        if final:
            self._fh.close()
            self._fh = None
        self._buf += data
        return True

    def read(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not self._next_block():
                raise DamagedFile("The data ended early. A part may be missing.")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


# --------------------------------------------------------------------------- #
# Pack / unpack (the engine)
# --------------------------------------------------------------------------- #

def pack_folder(folder, password: str, split_bytes: int = 0, show_progress: bool = True,
                images_only: bool = False):
    """Pack every file under `folder` into model.pkl (or numbered parts).

    Any file type is packed by default; pass images_only=True to pack images only.
    """
    folder = Path(folder).resolve()
    files = find_files(folder, images_only=images_only)
    if not files:
        raise CipherPickError(
            "No images found in that folder." if images_only else "No files found in that folder."
        )
    if not password:
        raise CipherPickError("The password can't be empty.")

    total = 0
    for item in files:
        try:
            total += item.stat().st_size
        except OSError:
            pass
    progress = Progress("Packing  ", total) if show_progress else None
    writer = PartWriter(folder, password, split_bytes)
    packed, skipped = 0, []

    try:
        for item in files:
            rel = item.relative_to(folder).as_posix().encode("utf-8")
            try:
                size = item.stat().st_size
                src = open(item, "rb")
            except OSError as exc:
                skipped.append((item, str(exc)))
                continue
            with src:
                writer.write(struct.pack(">I", len(rel)) + rel + struct.pack(">Q", size))
                left = size
                while left:
                    block = src.read(min(CHUNK, left))
                    if not block:
                        raise CipherPickError(f"'{item.name}' changed while packing. Please run again.")
                    writer.write(block)
                    left -= len(block)
                    if progress:
                        progress.add(len(block))
            packed += 1
        writer.write(struct.pack(">I", 0))   # end marker
        writer.close()
    except BaseException:
        writer.abort()
        raise

    # Success: swap in the new files.
    for old in existing_outputs(folder):
        old.unlink()
    count = len(writer.parts)
    outputs = []
    for i, tmp in enumerate(writer.parts, start=1):
        name = (OUT_NAME + OUT_EXT) if count == 1 else f"{OUT_NAME}-{i:05d}-of-{count:05d}{OUT_EXT}"
        final_path = folder / name
        os.replace(tmp, final_path)
        outputs.append(final_path)

    if progress:
        progress.finish()
    return PackResult(outputs, packed, total, skipped)


def gather_shards(folder: Path, m) -> list:
    """All numbered parts that belong with the part described by regex match m."""
    found = {}
    for x in folder.iterdir():
        mm = SHARD_RE.match(x.name)
        if (mm and x.is_file() and mm["stem"] == m["stem"] and mm["n"] == m["n"]
                and (mm["ext"] or "") == (m["ext"] or "")):
            found[int(mm["i"])] = x
    expected = int(m["n"])
    missing = [i for i in range(1, expected + 1) if i not in found]
    if missing:
        raise CipherPickError(
            "Some parts are missing: " + ", ".join(str(i) for i in missing)
            + f" (of {expected}). Put all parts in the same folder."
        )
    return [found[i] for i in range(1, expected + 1)]


def find_sets(folder: Path) -> list:
    """(label, [parts]) for every packed set in a folder."""
    sets, seen = [], set()
    for x in sorted(folder.iterdir()):
        if not x.is_file() or x.suffix.lower() != OUT_EXT:
            continue
        m = SHARD_RE.match(x.name)
        if m:
            key = (m["stem"], m["n"], m["ext"])
            if key in seen:
                continue
            seen.add(key)
            sets.append((f"{m['stem']}  ({int(m['n'])} parts)", gather_shards(folder, m)))
        else:
            sets.append((x.name, [x]))
    return sets


def find_parts(target) -> list:
    """Resolve a pasted file (any part) or folder into the ordered list of parts."""
    target = Path(target)
    if target.is_file():
        m = SHARD_RE.match(target.name)
        return gather_shards(target.parent, m) if m else [target]
    sets = find_sets(target)
    if not sets:
        raise CipherPickError("No packed .pkl file found in that folder.")
    if len(sets) > 1:
        raise CipherPickError("More than one packed file in that folder. Paste the exact file instead.")
    return sets[0][1]


def unpack_parts(parts, dest, password: str, show_progress: bool = True) -> int:
    """Restore every file from the packed parts into dest. Returns the file count."""
    dest = Path(dest).resolve()
    parts = [Path(p) for p in parts]
    total = sum(p.stat().st_size for p in parts)
    progress = Progress("Unpacking", total) if show_progress else None
    reader = PartReader(parts, password, progress)
    count = 0
    try:
        while True:
            (name_len,) = struct.unpack(">I", reader.read(4))
            if name_len == 0:
                break
            if name_len > 4096:
                raise DamagedFile("A stored file name looks corrupted.")
            try:
                rel = reader.read(name_len).decode("utf-8")
            except UnicodeDecodeError:
                raise DamagedFile("A stored file name looks corrupted.") from None
            (size,) = struct.unpack(">Q", reader.read(8))
            target = safe_join(dest, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "wb") as out:
                left = size
                while left:
                    block = reader.read(min(CHUNK, left))
                    out.write(block)
                    left -= len(block)
            count += 1
    finally:
        reader.close()
    if progress:
        progress.finish()
    return count


# --------------------------------------------------------------------------- #
# Friendly terminal screens
# --------------------------------------------------------------------------- #

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def say(text: str = "") -> None:
    print(text)


def ask(prompt: str) -> str:
    return input(paint(f"  {prompt}", "33") + " ").strip()


def ask_path(prompt: str, must_be_dir: bool = False) -> Path:
    while True:
        raw = ask(prompt + "\n  >").strip().strip('"').strip("'")
        if not raw:
            continue
        p = Path(os.path.expandvars(raw)).expanduser()
        if not p.exists():
            say(paint("  That location doesn't exist. Check the path and try again.", "31"))
        elif must_be_dir and not p.is_dir():
            say(paint("  That is a file. Please paste a folder location.", "31"))
        else:
            return p.resolve()


def confirm(question: str) -> bool:
    return ask(f"{question} (y/n)").lower().startswith("y")


def ask_split() -> int:
    while True:
        raw = ask("Split into parts? Type a size in MB (for example 50 or 100),\n  or press Enter for one single file:")
        if not raw:
            return 0
        if raw.isdigit() and int(raw) >= 1:
            return int(raw) * 1024 * 1024
        say(paint("  Please type a whole number like 50, or just press Enter.", "31"))


def ask_new_password() -> str:
    while True:
        first = getpass.getpass("  Choose a password (typing is hidden): ")
        if not first:
            say(paint("  The password can't be empty.", "31"))
            continue
        if len(first) < 8:
            say(paint("  Tip: a longer password (8+ characters, a few random words) is much safer.", "33"))
        if getpass.getpass("  Type it again to confirm: ") == first:
            return first
        say(paint("  The two passwords didn't match. Let's try again.", "31"))


def banner() -> None:
    inner = 41
    rows = [f"  CipherPick {__version__}", "  Lock a folder of files into one file"]
    say()
    say(paint("  ┌" + "─" * inner + "┐", "36"))
    for i, text in enumerate(rows):
        body = text.ljust(inner)
        say(paint("  │", "36") + (paint(body, "1") if i == 0 else body) + paint("│", "36"))
    say(paint("  └" + "─" * inner + "┘", "36"))
    say()


def ask_images_only() -> bool:
    while True:
        raw = ask("What should be packed?\n  [1] Everything: any kind of file (default)\n  [2] Images only\n  >")
        if raw in ("", "1"):
            return False
        if raw == "2":
            return True
        say(paint("  Please type 1 or 2, or just press Enter.", "31"))


def run_pack() -> None:
    folder = ask_path("Paste the folder that has your files:", must_be_dir=True)
    say()
    images_only = ask_images_only()
    files = find_files(folder, images_only=images_only)
    kind = "images" if images_only else "files"
    if not files:
        say(paint(f"\n  No {kind} were found in that folder (subfolders included).", "31"))
        return
    size = 0
    for p in files:
        try:
            size += p.stat().st_size
        except OSError:
            pass
    say(f"\n  Found {len(files)} {kind}, {human(size)} in total (subfolders included).\n")

    split_bytes = ask_split()
    old = existing_outputs(folder)
    if old and not confirm(f"\n  An earlier packed file is already in this folder. Replace it?"):
        say("\n  Nothing was changed.")
        return
    say()
    password = ask_new_password()
    say()

    result = pack_folder(folder, password, split_bytes, images_only=images_only)

    say(paint("\n  Done! Your files are locked.", "32"))
    say(f"  Packed {result.files} {kind} into {len(result.outputs)} file(s):")
    for out in result.outputs:
        say(f"    {out.name}   ({human(out.stat().st_size)})")
    say(f"  Saved in: {folder}")
    if result.skipped:
        say(paint(f"\n  {len(result.skipped)} file(s) couldn't be read and were skipped:", "33"))
        for path, why in result.skipped[:5]:
            say(f"    {path.name}: {why}")
    say("\n  Your original files were not touched.")
    say(paint("  Remember your password. There is no way to recover it.", "33"))


def run_unpack() -> None:
    target = ask_path("Paste the packed file (any part) or the folder it is in:")
    parts = find_parts(target)
    say(f"\n  Found {len(parts)} part(s), {human(sum(p.stat().st_size for p in parts))} in total.\n")

    default_dest = parts[0].parent / RESTORE_DIR
    raw = ask(f"Restore into which folder? Press Enter to use:\n  {default_dest}\n  >")
    dest = Path(os.path.expandvars(raw.strip('"').strip("'"))).expanduser() if raw else default_dest
    if dest.exists() and any(dest.iterdir()):
        if not confirm("\n  That folder isn't empty. Files with the same name will be overwritten. Continue?"):
            say("\n  Nothing was changed.")
            return

    for attempt in range(3):
        say()
        password = getpass.getpass("  Password (typing is hidden): ")
        say()
        try:
            count = unpack_parts(parts, dest, password)
        except WrongPassword as exc:
            say(paint(f"\n  {exc}", "31"))
            if attempt < 2:
                say("  Let's try again.")
            continue
        say(paint(f"\n  Done! Restored {count} files.", "32"))
        say(f"  Saved in: {Path(dest).resolve()}")
        return
    say(paint("\n  Too many wrong attempts. Run CipherPick again to retry.", "31"))


def main() -> None:
    if os.name == "nt":
        os.system("")  # switches on colour support in the Windows console
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass

    banner()
    say("  [1]  Pack    lock a folder of files into one protected file")
    say("  [2]  Unpack  restore your files from a protected file")
    say()
    try:
        while True:
            choice = ask("Choose 1 or 2:")
            if choice in ("1", "2"):
                break
        say()
        run_pack() if choice == "1" else run_unpack()
    except CipherPickError as exc:
        say(paint(f"\n  {exc}", "31"))
    except KeyboardInterrupt:
        say(paint("\n\n  Cancelled. Nothing was left half-written.", "33"))
    except OSError as exc:
        say(paint(f"\n  A file problem stopped CipherPick: {exc}", "31"))

    say()
    if sys.stdin is not None and sys.stdin.isatty():
        try:
            input("  Press Enter to close...")
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == "__main__":
    main()
