"""compare_artifacts: is the target running what was built? A binary inside a read root is
copied over SFTP into host memory, hashed, and its ELF header, build ID, interpreter and
DT_NEEDED entries are parsed on the host with the standard library. Nothing runs on the
target. An optional host file, named by base name inside a symbols directory, is compared."""

import hashlib
import struct
from pathlib import PurePosixPath
from typing import Literal

from .config import TargetProfile
from .debug import find_binary
from .errors import ToolFailure
from .policy import require_read_path, safe_text
from .schemas import ArtifactArgs, ArtifactData, ArtifactSide, ElfInfo, Envelope, Missing
from .tools import Record, require_canonical, result_for
from .transport import Files, Session

ARTIFACT_LIMIT = 64 * 1024 * 1024
CHUNK = 256 * 1024
MAX_HEADERS = 4096
MAX_NEEDED = 64
TEXT_LIMIT = 256

MACHINES = {
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}
TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_LOAD = 2, 3, 4, 1
SHT_SYMTAB, SHT_NOTE = 2, 7
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME = 0, 1, 5, 10, 14
NT_GNU_BUILD_ID = 3


class Malformed(Exception):
    pass


def unpack(fmt: str, blob: bytes, offset: int) -> tuple[int, ...]:
    if offset < 0 or offset + struct.calcsize(fmt) > len(blob):
        raise Malformed
    return struct.unpack_from(fmt, blob, offset)


def cstring(blob: bytes, offset: int) -> str | None:
    if not 0 <= offset < len(blob):
        return None
    end = blob.find(b"\0", offset, offset + TEXT_LIMIT + 1)
    raw = blob[offset : end if end != -1 else offset + TEXT_LIMIT]
    return safe_text(raw.decode("utf-8", "backslashreplace"))


def notes_build_id(blob: bytes, offset: int, size: int, align: int, e: str) -> str | None:
    """The GNU build-ID note in one note area, as lowercase hex."""
    position, end = offset, min(offset + size, len(blob))
    step = 8 if align == 8 else 4
    while position + 12 <= end:
        namesz, descsz, kind = unpack(e + "III", blob, position)
        name_at = position + 12
        desc_at = name_at + -(-namesz // step) * step
        following = desc_at + -(-descsz // step) * step
        if following > end or namesz > 256 or descsz > 1024:
            return None
        if kind == NT_GNU_BUILD_ID and blob[name_at : name_at + namesz] == b"GNU\0":
            return blob[desc_at : desc_at + descsz].hex()
        position = following
    return None


def parse_elf(blob: bytes) -> ElfInfo | None:
    """None when the file is not ELF; raises Malformed when its tables do not fit the file."""
    if blob[:4] != b"\x7fELF" or len(blob) < 52:
        return None
    wide = {1: False, 2: True}.get(blob[4])
    e = {1: "<", 2: ">"}.get(blob[5])
    if wide is None or e is None:
        raise Malformed
    if wide:
        (
            kind,
            machine,
            _,
            entry,
            phoff,
            shoff,
            _,
            _,
            phentsize,
            phnum,
            shentsize,
            shnum,
            shstrndx,
        ) = unpack(e + "HHIQQQIHHHHHH", blob, 16)
        ph_fmt, sh_fmt, dyn_fmt = e + "IIQQQQQQ", e + "IIQQQQIIQQ", e + "qQ"
    else:
        (
            kind,
            machine,
            _,
            entry,
            phoff,
            shoff,
            _,
            _,
            phentsize,
            phnum,
            shentsize,
            shnum,
            shstrndx,
        ) = unpack(e + "HHIIIIIHHHHHH", blob, 16)
        ph_fmt, sh_fmt, dyn_fmt = e + "IIIIIIII", e + "IIIIIIIIII", e + "iI"
    if phnum > MAX_HEADERS or shnum > MAX_HEADERS:
        raise Malformed
    segments = []
    for i in range(phnum if phoff else 0):
        if phentsize < struct.calcsize(ph_fmt):
            raise Malformed
        fields = unpack(ph_fmt, blob, phoff + i * phentsize)
        if wide:
            p_type, _, p_offset, p_vaddr, _, p_filesz, _, p_align = fields
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, _, p_align = fields
        segments.append((p_type, p_offset, p_vaddr, p_filesz, p_align))
    sections = []
    for i in range(shnum if shoff else 0):
        if shentsize < struct.calcsize(sh_fmt):
            raise Malformed
        fields = unpack(sh_fmt, blob, shoff + i * shentsize)
        sh_name, sh_type, _, _, sh_offset, sh_size, _, _, sh_align, _ = fields
        sections.append((sh_name, sh_type, sh_offset, sh_size, sh_align))

    interpreter = None
    build_id = None
    for p_type, p_offset, _, p_filesz, p_align in segments:
        if p_type == PT_INTERP:
            interpreter = cstring(blob, p_offset)
        elif p_type == PT_NOTE and build_id is None:
            build_id = notes_build_id(blob, p_offset, p_filesz, p_align, e)
    for _, sh_type, sh_offset, sh_size, sh_align in sections:
        if sh_type == SHT_NOTE and build_id is None:
            build_id = notes_build_id(blob, sh_offset, sh_size, sh_align, e)

    def file_offset(vaddr: int) -> int | None:
        for p_type, p_offset, p_vaddr, p_filesz, _ in segments:
            if p_type == PT_LOAD and p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
        return None

    needed_at: list[int] = []
    soname_at = strtab = None
    for p_type, p_offset, _, p_filesz, _ in segments:
        if p_type != PT_DYNAMIC:
            continue
        width = struct.calcsize(dyn_fmt)
        for i in range(min(p_filesz // width, 4096)):
            tag, value = unpack(dyn_fmt, blob, p_offset + i * width)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed_at.append(value)
            elif tag == DT_SONAME:
                soname_at = value
            elif tag == DT_STRTAB:
                strtab = file_offset(value)
    needed = []
    if strtab is not None:
        for at in needed_at[:MAX_NEEDED]:
            if (name := cstring(blob, strtab + at)) is not None:
                needed.append(name)
    soname = cstring(blob, strtab + soname_at) if strtab is not None and soname_at else None

    names = []
    if 0 < shstrndx < len(sections):
        table = sections[shstrndx][2]
        names = [cstring(blob, table + s[0]) or "" for s in sections]
    return ElfInfo(
        elf_class="ELF64" if wide else "ELF32",
        endian="little" if e == "<" else "big",
        type=TYPES.get(kind, f"0x{kind:x}"),
        machine=MACHINES.get(machine, f"0x{machine:x}"),
        entry=f"0x{entry:x}",
        interpreter=interpreter,
        needed=needed,
        soname=soname,
        build_id=build_id,
        has_symtab=any(s[1] == SHT_SYMTAB for s in sections),
        has_debug_info=any(n in (".debug_info", ".zdebug_info") for n in names),
    )


def describe(name: str, blob: bytes, warnings: list[str], where: str) -> ArtifactSide:
    try:
        elf = parse_elf(blob)
    except Malformed:
        elf = None
        warnings.append(f"The {where} file starts like ELF but its tables do not fit the file")
    return ArtifactSide(
        name=safe_text(name), size=len(blob), sha256=hashlib.sha256(blob).hexdigest(), elf=elf
    )


Verdict = Literal["identical", "same_build_id", "different_build", "different_bytes"]


def compare(target: ArtifactSide, host: ArtifactSide) -> tuple[Verdict, str]:
    t, h = target.elf, host.elf
    if target.sha256 == host.sha256:
        return "identical", "The target file and the host file are byte-identical."
    t_id, h_id = (t.build_id if t else None), (h.build_id if h else None)
    if t_id and h_id and t_id == h_id:
        stripped = t is not None and h is not None and h.has_symtab and not t.has_symtab
        return "same_build_id", (
            "Same build ID, different bytes: both come from the same link"
            + (", and the target copy is stripped" if stripped else "")
            + ". The code the target runs is that build."
        )
    if t_id and h_id:
        return "different_build", "Different build IDs: the target runs a different build."
    return "different_bytes", (
        "The bytes differ and "
        + ("neither file" if not t_id and not h_id else "only one file")
        + " has a build ID, so a stripped copy of the same build cannot be told from a "
        "different build."
    )


async def read_whole(files: Files, path: str, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = await files.read(path, len(data), min(CHUNK, size - len(data)))
        if not chunk:
            raise ToolFailure("target_error", "File shrank while it was read", retryable=True)
        data.extend(chunk)
    return bytes(data)


async def compare_artifacts(
    profile: TargetProfile, session: Session, args: ArtifactArgs, record: Record
) -> Envelope[ArtifactData]:
    path = require_read_path(args.path, profile.read_roots)
    host_path = None
    if args.host_file is not None:
        if profile.symbols is None:
            raise ToolFailure("configuration_error", "This profile names no symbols directories")
        host_path = find_binary(profile.symbols, args.host_file)
        if host_path is None:
            raise ToolFailure(
                "host_file_not_found", "No regular file of this name is in a symbols directory"
            )
    async with session.files() as files:
        for directory in reversed(path.parents):
            if directory == PurePosixPath("/"):
                continue
            if (await files.lstat(str(directory))).kind != "directory":
                raise ToolFailure("path_denied", "Every path component must be a real directory")
        entry = await files.lstat(str(path))
        if entry.kind != "file" or entry.size is None:
            raise ToolFailure("path_denied", "Only a regular file can be compared")
        if entry.size > ARTIFACT_LIMIT:
            raise ToolFailure("too_large", f"File exceeds {ARTIFACT_LIMIT // 2**20} MiB")
        canonical = await require_canonical(files, path, profile.read_roots, allow_root=False)
        record("sftp_read_artifact", bytes=entry.size)
        blob = await read_whole(files, str(canonical), entry.size)
    warnings: list[str] = []
    target = describe(path.name, blob, warnings, "target")
    host = None
    comparison: Verdict | None = None
    explanation = "No host file was named; only the target file was described."
    missing: list[Missing] = []
    if host_path is not None:
        size = host_path.stat().st_size
        if size > ARTIFACT_LIMIT:
            raise ToolFailure("too_large", f"Host file exceeds {ARTIFACT_LIMIT // 2**20} MiB")
        record("host_read_artifact", bytes=size)
        host = describe(host_path.name, host_path.read_bytes(), warnings, "host")
        comparison, explanation = compare(target, host)
        if target.elf and host.elf and target.elf.machine != host.elf.machine:
            warnings.append("The two files are built for different machines")
    if target.elf is None:
        warnings.append("The target file is not ELF; only its size and hash are reported")
    elif target.elf.build_id is None:
        missing.append(Missing(reason="not_found", scope="GNU build-ID note in the target file"))
    return result_for(
        profile,
        ArtifactData(target=target, host=host, comparison=comparison, explanation=explanation),
        warnings,
        missing=missing,
    )
