"""Build harmless fake files to test the YARA rules.

They only hold ELF metadata and plain strings: no code, nothing loadable.
"""
import struct
from pathlib import Path

ET_REL, ET_EXEC = 1, 2


def fake_elf(elf_type, *strings):
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = ident + struct.pack("<HH", elf_type, 62) + bytes(44)
    return header + b"".join(s.encode() + b"\0" for s in strings)


def fake_so(defined=(), imported=()):
    """Shared object with only a dynamic symbol table (no code)."""
    names = list(defined) + list(imported)
    dynstr, symbols = b"\0", bytes(24)
    for index, name in enumerate(names):
        section = 4 if index < len(defined) else 0
        symbols += struct.pack("<IBBHQQ", len(dynstr), 0x12, 0, section, 0, 0)
        dynstr += name.encode() + b"\0"
    shstrtab = b"\0.dynsym\0.dynstr\0.shstrtab\0.text\0"
    offsets = [64, 64 + len(symbols), 64 + len(symbols) + len(dynstr)]
    table_offset = offsets[2] + len(shstrtab)

    def section(name, kind, offset, size, link=0, entry=0):
        return struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, offset, size, link, 1, 1, entry)

    sections = (
        bytes(64)
        + section(1, 11, offsets[0], len(symbols), link=2, entry=24)
        + section(9, 3, offsets[1], len(dynstr))
        + section(17, 3, offsets[2], len(shstrtab))
        + section(27, 1, table_offset, 0)
    )
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, table_offset, 0, 64, 0, 0, 64, 5, 3)
    return header + symbols + dynstr + shstrtab + sections


VERMAGIC = "vermagic=0.0.0-fake SMP"
FIXTURES = {
    "positive/hooks_kprobe.ko": fake_elf(ET_REL, VERMAGIC, "register_kprobe", "kallsyms_lookup_name"),
    "positive/hooks_ftrace.ko": fake_elf(ET_REL, VERMAGIC, "ftrace_set_filter_ip", "getdents64", "sys_call_table"),
    "negative/single_hook.ko": fake_elf(ET_REL, VERMAGIC, "register_kprobe"),
    "negative/clean_module.ko": fake_elf(ET_REL, VERMAGIC, "printk"),
    "negative/userland_binary.bin": fake_elf(ET_EXEC, VERMAGIC, "register_kprobe", "getdents64"),
    "negative/notes.txt": b"vermagic= register_kprobe getdents64 are words in a text file\n",
    "positive/preload_readdir.so": fake_so(["readdir", "readdir64"], ["dlsym"]),
    "positive/preload_file_hooks.so": fake_so(["fopen", "__xstat"], ["dlsym"]),
    "negative/uses_readdir.so": fake_so(["my_function"], ["readdir", "fopen", "stat", "dlsym"]),
    "negative/single_fopen.so": fake_so(["fopen"], ["dlsym"]),
    "negative/fake_libc.so": fake_so(["__libc_start_main", "readdir", "fopen", "stat", "dlsym"]),
}

root = Path(__file__).parent
for name, content in FIXTURES.items():
    path = root / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(content)
