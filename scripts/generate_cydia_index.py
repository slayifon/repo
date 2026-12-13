#!/usr/bin/env python3
"""Generate flat Cydia/APT package indexes for the repository root."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEBS = ROOT / "debs"
RELEASE = ROOT / "Release"
INDEX_FILES = ("Packages", "Packages.gz", "Packages.bz2")
GENERATED_FIELDS = {"filename", "size", "md5sum", "sha1", "sha256"}
REQUIRED_RELEASE_FIELDS = {
    "origin",
    "label",
    "suite",
    "version",
    "codename",
    "architectures",
    "components",
    "description",
}


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"cydia-index: error: {message}")


def parse_control(text: str, source: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")):
            if current is None:
                fail(f"{source}: control continuation without a field")
            fields[current] += "\n" + line
            continue
        if not line:
            continue
        key, separator, value = line.partition(":")
        if not separator or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", key):
            fail(f"{source}: malformed control field: {line!r}")
        normalized = key.lower()
        if normalized in fields:
            fail(f"{source}: duplicate control field {key}")
        fields[normalized] = value.lstrip()
        current = normalized
    return fields


def control_text_without_index_fields(text: str) -> str:
    kept: list[str] = []
    omit = False
    for line in text.splitlines():
        if line and not line.startswith((" ", "\t")):
            key = line.partition(":")[0].lower()
            omit = key in GENERATED_FIELDS
        if not omit:
            kept.append(line)
    return "\n".join(kept).strip() + "\n"


def read_control_from_ar(path: Path) -> str:
    """Fallback for local checks on hosts without dpkg-deb."""
    raw = path.read_bytes()
    if not raw.startswith(b"!<arch>\n"):
        fail(f"{path.name}: not a Debian ar archive")
    offset = 8
    while offset + 60 <= len(raw):
        header = raw[offset : offset + 60]
        if header[58:60] != b"`\n":
            fail(f"{path.name}: malformed ar member header")
        name = header[:16].decode("ascii", "strict").strip().rstrip("/")
        try:
            size = int(header[48:58].decode("ascii", "strict").strip())
        except ValueError:
            fail(f"{path.name}: malformed ar member size")
        offset += 60
        member = raw[offset : offset + size]
        if len(member) != size:
            fail(f"{path.name}: truncated ar member")
        offset += size + (size & 1)
        if name.startswith("control.tar"):
            try:
                with tarfile.open(fileobj=io.BytesIO(member), mode="r:*") as archive:
                    control = archive.extractfile("./control") or archive.extractfile("control")
                    if control is None:
                        fail(f"{path.name}: control archive has no control file")
                    return control.read().decode("utf-8", "strict")
            except (tarfile.TarError, UnicodeError) as error:
                fail(f"{path.name}: cannot read control archive: {error}")
    fail(f"{path.name}: control archive member is missing")


def read_package(path: Path) -> tuple[str, str, bytes]:
    relative = path.relative_to(ROOT).as_posix()
    if any(character.isspace() for character in relative) or "\n" in relative:
        fail(f"package path contains whitespace or a newline: {relative!r}")
    if path.is_symlink() or not path.is_file():
        fail(f"package must be a regular file, not a symlink: {relative}")

    try:
        result = subprocess.run(
            ["dpkg-deb", "--field", str(path)],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
    except FileNotFoundError:
        control_text = read_control_from_ar(path)
    else:
        if result.returncode:
            fail(f"dpkg-deb could not read {relative}: {result.stderr.strip()}")
        control_text = result.stdout

    fields = parse_control(control_text, relative)
    for required in ("package", "version", "architecture"):
        if not fields.get(required):
            fail(f"{relative}: missing required field {required.title()}")
    if fields["architecture"] not in {"iphoneos-arm", "all"}:
        fail(
            f"{relative}: architecture {fields['architecture']!r} is not supported by "
            "this iphoneos-arm repository"
        )
    if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", fields["package"]):
        fail(f"{relative}: invalid Debian package name {fields['package']!r}")

    raw = path.read_bytes()
    digest = lambda name: hashlib.new(name, raw).hexdigest()
    stanza = control_text_without_index_fields(control_text)
    stanza += f"Filename: {relative}\n"
    stanza += f"Size: {len(raw)}\n"
    stanza += f"MD5sum: {digest('md5')}\n"
    stanza += f"SHA1: {digest('sha1')}\n"
    stanza += f"SHA256: {digest('sha256')}\n"
    return fields["package"], fields["version"], stanza.encode("utf-8")


def release_without_checksums(text: str) -> str:
    checksum_fields = {"md5sum", "sha1", "sha256"}
    kept: list[str] = []
    skipping = False
    for line in text.splitlines():
        if line and not line.startswith((" ", "\t")) and ":" in line:
            key = line.partition(":")[0].lower()
            skipping = key in checksum_fields
        if not skipping:
            kept.append(line)
    return "\n".join(kept).rstrip()


def checksum_block(label: str, files: list[tuple[str, bytes]], algorithm: str) -> str:
    lines = [f"{label}:"]
    for name, content in files:
        digest = hashlib.new(algorithm, content).hexdigest()
        lines.append(f" {digest} {len(content):16d} {name}")
    return "\n".join(lines)


def main() -> None:
    if not DEBS.is_dir():
        fail("debs/ directory is missing")
    if not RELEASE.is_file():
        fail("Release file is missing")

    release_text = RELEASE.read_text(encoding="utf-8")
    release_fields = parse_control(release_text, "Release")
    missing = sorted(REQUIRED_RELEASE_FIELDS - release_fields.keys())
    if missing:
        fail("Release is missing required fields: " + ", ".join(missing))
    architectures = release_fields["architectures"].split()
    if "iphoneos-arm" not in architectures:
        fail("Release Architectures must include iphoneos-arm")

    packages: list[tuple[str, str, str, bytes]] = []
    for package_path in sorted(DEBS.rglob("*.deb")):
        package_name, version, stanza = read_package(package_path)
        packages.append((package_name, version, package_path.name, stanza))

    # Stable ordering keeps generated indexes reproducible between runs.
    packages.sort(key=lambda item: (item[0], item[1], item[2]))
    packages_content = b"\n".join(item[3] for item in packages)
    if packages_content and not packages_content.endswith(b"\n"):
        packages_content += b"\n"
    packages_gz = gzip.compress(packages_content, compresslevel=9, mtime=0)
    packages_bz2 = bz2.compress(packages_content, compresslevel=9)

    output_content = {
        "Packages": packages_content,
        "Packages.gz": packages_gz,
        "Packages.bz2": packages_bz2,
    }
    for filename, content in output_content.items():
        (ROOT / filename).write_bytes(content)

    base_release = release_without_checksums(release_text)
    checksum_files = [(name, output_content[name]) for name in INDEX_FILES]
    updated_release = base_release + "\n\n"
    updated_release += "\n\n".join(
        (
            checksum_block("MD5Sum", checksum_files, "md5"),
            checksum_block("SHA1", checksum_files, "sha1"),
            checksum_block("SHA256", checksum_files, "sha256"),
        )
    )
    RELEASE.write_text(updated_release + "\n", encoding="utf-8")
    print(f"Indexed {len(packages)} Debian package(s).")
    for filename in INDEX_FILES:
        print(f"Wrote {filename} ({len(output_content[filename])} bytes).")
    print("Updated Release checksums; existing repository metadata was preserved.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, UnicodeError, subprocess.SubprocessError) as error:
        print(f"cydia-index: error: {error}", file=sys.stderr)
        raise SystemExit(1)
