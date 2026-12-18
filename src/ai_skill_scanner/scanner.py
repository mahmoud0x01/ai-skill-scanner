"""Read skill inputs within fixed budgets without extracting or executing them."""

from contextlib import contextmanager
import gzip
import io
import os
from pathlib import Path
import re
import stat
import struct
import tarfile
from time import perf_counter
import unicodedata
import zipfile
import zlib

from .model import Finding, Rule, Scan, Severity
from .rules import EMBEDDED, inspect_text

MIB = 1024 * 1024
MAX_FILE = 512 * 1024
MAX_ARCHIVE = 32 * MIB
MAX_UNPACKED = 64 * MIB
MAX_TOTAL_TEXT = 64 * MIB
MAX_MEMBERS = 2_000
MAX_TREE_ENTRIES = 12_000
MAX_SCAN_ENTRIES = 20_000
MAX_DEPTH = 24
MAX_ZIP_DIRECTORY = MIB
ARCHIVES = (".zip", ".skill", ".tar", ".tar.gz", ".tgz")
OTHER_ARCHIVES = (".gz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".tar.bz2", ".tar.xz")
ASSETS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".ttf", ".otf", ".woff", ".woff2",
          ".mp3", ".mp4", ".wav", ".mov", ".webm", ".flac"}
BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".pyc", ".pyd", ".wasm", ".class", ".msi", ".jar",
                   ".node", ".appimage", ".com", ".bin"}
IGNORE_DIRS = {".git", "__pycache__", ".DS_Store"}
MAGIC = (b"\x7fELF", b"\x00asm", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe",
         b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
RESERVED = re.compile(r"(?i)^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)")
ZIP_END = struct.Struct("<4s4H2LH")

TRAVERSAL = Rule("PKG001", Severity.HIGH, "Package integrity", "High", "Unsafe archive member name",
                 "An unsafe extractor could write outside the skill directory or access a special path.",
                 "Reject the bundle until its paths have been reviewed and corrected.")
LINK = Rule("PKG002", Severity.MEDIUM, "Package integrity", "High", "Archive link or special file",
            "A link or special file can redirect reads or writes when another tool installs the bundle.",
            "Inspect the packaging metadata and use regular files for portable skill bundles.")
COLLISION = Rule("PKG003", Severity.HIGH, "Package integrity", "High", "Colliding archive paths",
                 "Installers can choose different entries or overwrite an existing file during extraction.",
                 "Rebuild the bundle with unique, portable member names.")


class InputError(ValueError):
    """A bounded, user-facing input error."""


def count_entry(scan: Scan) -> None:
    scan.entries += 1
    if scan.entries > MAX_SCAN_ENTRIES:
        raise InputError("Total file and archive entry limit reached.")


def link_like(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


@contextmanager
def regular_file(path: Path, limit: int):
    info = path.lstat()
    if link_like(info) or not stat.S_ISREG(info.st_mode):
        raise InputError("Skipped link or non-regular file.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        current = os.fstat(source.fileno())
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(info, current):
            raise InputError("File changed while opening.")
        if current.st_size > limit:
            raise InputError(f"File exceeds the {limit // 1024:,} KiB size limit.")
        yield source


def decode_text(data: bytes):
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        codec = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16"
    elif b"\x00" in data:
        return None
    else:
        codec = "utf-8-sig"
    try:
        return data.decode(codec)
    except UnicodeDecodeError:
        return None


def scan_bytes(scan: Scan, name: str, data: bytes) -> None:
    suffix = Path(name).suffix.lower()
    if len(data) > MAX_FILE:
        scan.skip(name, "File exceeds the 512 KiB text limit.")
        return
    pe = (len(data) >= 64 and data[:2] == b"MZ"
          and data[int.from_bytes(data[60:64], "little"):].startswith(b"PE\0\0"))
    if suffix in BINARY_SUFFIXES or data.startswith(MAGIC) or pe:
        scan.add(Finding(EMBEDDED, name))
        scan.skip(name, "Executable content was identified by type or file signature.")
        return
    if name.lower().endswith(ARCHIVES + OTHER_ARCHIVES) or data.startswith((b"PK\x03\x04", b"\x1f\x8b")):
        scan.skip(name, "Nested archive was not opened. Scan it separately if trusted to handle.")
        return
    source = decode_text(data)
    if source is None:
        asset = suffix in ASSETS
        scan.skip(name, "Media asset excluded from text analysis." if asset else
                  "Binary content or unsupported text encoding.", incomplete=not asset)
        return
    if scan.size + len(data) > MAX_TOTAL_TEXT:
        scan.skip(name, "Total inspected text limit reached.")
        return
    scan.files += 1
    scan.size += len(data)
    inspect_text(scan, name, source, suffix)


def scan_local_file(scan: Scan, path: Path) -> None:
    try:
        with regular_file(path, MAX_FILE) as source:
            scan_bytes(scan, str(path), source.read(MAX_FILE + 1))
    except InputError as error:
        scan.skip(str(path), str(error))
    except OSError:
        scan.skip(str(path), "File could not be read.")


def scan_tree(scan: Scan, root: Path, follow_skill_links: bool) -> None:
    entries_seen = 0
    scanned_roots = {root.resolve()}

    def walk(directory: Path, depth: int) -> None:
        nonlocal entries_seen
        if depth > MAX_DEPTH:
            scan.skip(str(directory), "Directory exceeds the traversal depth limit.")
            return
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    count_entry(scan)
                    entries_seen += 1
                    if entries_seen > MAX_TREE_ENTRIES or scan.size >= MAX_TOTAL_TEXT:
                        raise InputError("Directory entry or total inspected text limit reached.")
                    if entry.name in IGNORE_DIRS:
                        continue
                    path = Path(entry.path)
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if link_like(info):
                            if follow_skill_links and depth == 0:
                                resolved = path.resolve(strict=True)
                                marker = resolved / "SKILL.md"
                                if resolved.is_dir() and marker.is_file() and not marker.is_symlink():
                                    if resolved not in scanned_roots:
                                        scanned_roots.add(resolved)
                                        walk(resolved, depth + 1)
                                    continue
                            scan.skip(str(path), "Link or filesystem reparse point was not followed.")
                        elif stat.S_ISDIR(info.st_mode):
                            walk(path, depth + 1)
                        elif stat.S_ISREG(info.st_mode):
                            if path.name.lower().endswith(ARCHIVES):
                                scan_archive(scan, path)
                            else:
                                scan_local_file(scan, path)
                        else:
                            scan.skip(str(path), "Non-regular file was not opened.")
                    except (OSError, RuntimeError):
                        scan.skip(str(path), "Entry could not be accessed or resolved.")
        except OSError:
            scan.skip(str(directory), "Directory could not be read.")

    try:
        walk(root, 0)
    except InputError as error:
        scan.skip(str(root), str(error))


def member_path(name: str):
    # Apply portable path rules before considering a member for content reads.
    parts = name.rstrip("/").split("/")
    if (len(parts) > MAX_DEPTH or len(name) > 1024 or "\\" in name
            or any(part in {"", ".", ".."} or part.endswith((" ", ".")) or RESERVED.match(part)
                   or any(char in ':*?"<>|' or ord(char) < 32 for char in part) for part in parts)):
        return None
    return tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)


class MemberIndex:
    def __init__(self, scan: Scan, path: Path):
        self.scan = scan
        self.path = path
        self.size = 0
        self.kinds = {}
        self.names = set()

    def allow(self, name: str, size: int, directory: bool, special: bool):
        label = f"{self.path}!{name[:1100]}"
        key = member_path(name)
        if key is None:
            self.scan.add(Finding(TRAVERSAL, label))
            self.scan.skip(label, "Unsafe or non-portable member path.")
            return None
        collision = (key in self.names or (key in self.kinds and not directory)
                     or any(self.kinds.get(key[:index]) == "file" for index in range(1, len(key))))
        if collision:
            self.scan.add(Finding(COLLISION, label))
            self.scan.skip(label, "Conflicts with another archive member.")
            return None
        self.names.add(key)
        for index in range(1, len(key)):
            self.kinds[key[:index]] = "directory"
        self.kinds[key] = "directory" if directory else "file"
        if special:
            self.scan.add(Finding(LINK, label))
            self.scan.skip(label, "Archive link or special file was not opened.")
            return None
        if directory:
            return None
        if size < 0:
            raise InputError("Invalid archive member size.")
        self.size += size
        if self.size > MAX_UNPACKED:
            raise InputError("Archive exceeds the 64 MiB expanded size limit.")
        if size > MAX_FILE:
            self.scan.skip(label, "Archive member exceeds the 512 KiB text limit.")
            return None
        return label


def validate_zip(source) -> None:
    # Inspect the footer before zipfile loads the central directory into memory.
    length = source.seek(0, os.SEEK_END)
    offset = max(0, length - (ZIP_END.size + 65535))
    source.seek(offset)
    tail = source.read()
    footer = tail.rfind(b"PK\x05\x06")
    if footer < 0 or footer + ZIP_END.size > len(tail):
        raise InputError("ZIP end record is missing or malformed.")
    _, disk, cd_disk, entries_disk, entries, size, start, comment = ZIP_END.unpack_from(tail, footer)
    if (disk or cd_disk or entries_disk != entries or footer + ZIP_END.size + comment != len(tail)
            or start + size > offset + footer
            or (footer >= 20 and tail[footer - 20:footer - 16] == b"PK\x06\x07")):
        raise InputError("Unsupported ZIP layout. Use a standard single-volume ZIP.")
    if entries > MAX_MEMBERS or size > MAX_ZIP_DIRECTORY:
        raise InputError("ZIP exceeds the entry count or central directory limit.")
    source.seek(0)


def scan_zip(scan: Scan, path: Path, source) -> None:
    validate_zip(source)
    index = MemberIndex(scan, path)
    with zipfile.ZipFile(source) as archive:
        if len(archive.infolist()) > MAX_MEMBERS:
            raise InputError("Archive exceeds the member count limit.")
        for item in archive.infolist():
            count_entry(scan)
            if scan.size >= MAX_TOTAL_TEXT:
                raise InputError("Total inspected text limit reached.")
            mode = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            directory = item.is_dir() or mode == stat.S_IFDIR
            special = mode not in {0, stat.S_IFDIR, stat.S_IFREG}
            label = index.allow(item.orig_filename, item.file_size, directory, special)
            if label is None:
                continue
            if item.flag_bits & 1:
                scan.skip(label, "Encrypted archive member.")
                continue
            # Limiting compression methods also avoids unbounded ZIP LZMA dictionaries.
            if item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                scan.skip(label, "Unsupported ZIP compression method.")
                continue
            try:
                with archive.open(item) as member:
                    scan_bytes(scan, label, member.read(MAX_FILE + 1))
            except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error):
                scan.skip(label, "Archive member could not be decoded or failed its checksum.")


def scan_tar(scan: Scan, path: Path, source) -> None:
    compressed = source.read(2) == b"\x1f\x8b"
    source.seek(0)
    if compressed:
        # Bound expansion before tarfile reads any attacker-controlled long-name or PAX metadata.
        with gzip.GzipFile(fileobj=source) as stream:
            expanded = stream.read(MAX_UNPACKED + 1)
        if len(expanded) > MAX_UNPACKED:
            raise InputError("Archive exceeds the 64 MiB expanded size limit.")
        source = io.BytesIO(expanded)
    index = MemberIndex(scan, path)
    with tarfile.open(fileobj=source, mode="r:") as archive:
        for count, item in enumerate(archive, 1):
            count_entry(scan)
            if count > MAX_MEMBERS or scan.size >= MAX_TOTAL_TEXT:
                raise InputError("Archive member count or total inspected text limit reached.")
            if item.isdir() and item.name in {".", "./"}:
                continue
            name = item.name[2:] if item.name.startswith("./") else item.name
            label = index.allow(name, item.size, item.isdir(),
                                not (item.isfile() or item.isdir()) or item.issparse())
            if label is not None:
                with archive.extractfile(item) as member:
                    scan_bytes(scan, label, member.read(MAX_FILE + 1))


def scan_archive(scan: Scan, path: Path) -> None:
    try:
        with regular_file(path, MAX_ARCHIVE) as source:
            if path.name.lower().endswith((".zip", ".skill")):
                scan_zip(scan, path, source)
            else:
                scan_tar(scan, path, source)
    except InputError as error:
        scan.skip(str(path), str(error))
    except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError, EOFError, zlib.error, RecursionError):
        scan.skip(str(path), "Archive could not be decoded or is malformed.")


def scan_paths(paths: list[Path], follow_skill_links: bool = False) -> Scan:
    start = perf_counter()
    targets = list(dict.fromkeys(path.expanduser().absolute() for path in paths))
    scan = Scan([str(path) for path in targets])
    for path in targets:
        if scan.size >= MAX_TOTAL_TEXT or scan.entries > MAX_SCAN_ENTRIES:
            scan.skip(str(path), "Total scan limit reached.")
            continue
        before = scan.files, len(scan.gaps), len(scan.findings)
        try:
            info = path.lstat()
            if link_like(info):
                scan.skip(str(path), "Input is a link or filesystem reparse point. Select its target explicitly.")
            elif stat.S_ISDIR(info.st_mode):
                scan_tree(scan, path, follow_skill_links)
            elif path.name.lower().endswith(ARCHIVES):
                scan_archive(scan, path)
            elif path.name.lower().endswith(OTHER_ARCHIVES):
                scan.skip(str(path), "Unsupported archive type. Use ZIP, .skill, TAR or TAR.GZ.")
            else:
                scan_local_file(scan, path)
        except OSError:
            scan.skip(str(path), "Input does not exist or could not be accessed.")
        if before == (scan.files, len(scan.gaps), len(scan.findings)):
            scan.skip(str(path), "No files were available for inspection.")
    scan.elapsed = perf_counter() - start
    scan.sort()
    return scan
