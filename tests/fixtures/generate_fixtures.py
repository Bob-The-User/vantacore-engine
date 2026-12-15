"""Deterministic binary test fixture generator for VantaCore Engine."""

import os
import struct
from pathlib import Path

FIXTURES_DIR = Path(__file__).parent


def generate_elf_core() -> None:
    """Generate mock_elf_core_x86_64.bin."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = struct.pack("<H", 4)      # ET_CORE = 4
    e_machine = struct.pack("<H", 62)  # EM_X86_64 = 62
    e_version = struct.pack("<I", 1)
    e_entry = struct.pack("<Q", 0)
    e_phoff = struct.pack("<Q", 0)
    e_shoff = struct.pack("<Q", 0)
    e_flags = struct.pack("<I", 0)
    e_ehsize = struct.pack("<H", 64)
    e_phentsize = struct.pack("<H", 56)
    e_phnum = struct.pack("<H", 0)
    e_shentsize = struct.pack("<H", 64)
    e_shnum = struct.pack("<H", 0)
    e_shstrndx = struct.pack("<H", 0)

    header = (
        e_ident
        + e_type
        + e_machine
        + e_version
        + e_entry
        + e_phoff
        + e_shoff
        + e_flags
        + e_ehsize
        + e_phentsize
        + e_phnum
        + e_shentsize
        + e_shnum
        + e_shstrndx
    )

    assert len(header) == 64, f"Header length is {len(header)}, expected 64"

    out_path = FIXTURES_DIR / "mock_elf_core_x86_64.bin"
    out_path.write_bytes(header)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(header)} bytes)")


def generate_raw_dram() -> None:
    """Generate mock_raw_dram.bin (16MB flat binary with synthetic pointers)."""
    size = 16 * 1024 * 1024
    pattern = bytes(range(256))
    data = pattern * (size // 256)
    buf = bytearray(data)

    buf[0x1000 : 0x1000 + 8] = struct.pack("<Q", 0x1000)
    buf[0x2000 : 0x2000 + 8] = struct.pack("<Q", 0x2000)

    out_path = FIXTURES_DIR / "mock_raw_dram.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_cisco_ios() -> None:
    """Generate mock_cisco_ios.bin (flat binary with IOS banner)."""
    buf = bytearray(1 * 1024 * 1024)
    banner1 = b"Cisco IOS Software, Version 15.4(3)M2\x00"
    banner2 = b"IOS (tm) C2900 Software\x00"

    buf[0 : len(banner1)] = banner1
    buf[0x100 : 0x100 + len(banner2)] = banner2

    out_path = FIXTURES_DIR / "mock_cisco_ios.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_cisco_asa_lina() -> None:
    """Generate mock_cisco_asa_lina.bin."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = struct.pack("<H", 4)      # ET_CORE = 4
    e_machine = struct.pack("<H", 62)  # EM_X86_64 = 62
    e_version = struct.pack("<I", 1)
    e_entry = struct.pack("<Q", 0)
    e_phoff = struct.pack("<Q", 64)    # PHDR at offset 64
    e_shoff = struct.pack("<Q", 0)
    e_flags = struct.pack("<I", 0)
    e_ehsize = struct.pack("<H", 64)
    e_phentsize = struct.pack("<H", 56)
    e_phnum = struct.pack("<H", 1)     # 1 program header
    e_shentsize = struct.pack("<H", 64)
    e_shnum = struct.pack("<H", 0)
    e_shstrndx = struct.pack("<H", 0)

    elf_header = (
        e_ident
        + e_type
        + e_machine
        + e_version
        + e_entry
        + e_phoff
        + e_shoff
        + e_flags
        + e_ehsize
        + e_phentsize
        + e_phnum
        + e_shentsize
        + e_shnum
        + e_shstrndx
    )
    assert len(elf_header) == 64

    p_type = struct.pack("<I", 4)        # PT_NOTE = 4
    p_flags = struct.pack("<I", 0)
    # Note data starts after header + phdr = 64 + 56 = 120
    p_offset = struct.pack("<Q", 120)
    p_vaddr = struct.pack("<Q", 0)
    p_paddr = struct.pack("<Q", 0)
    p_filesz = struct.pack("<Q", 156)    # 156 bytes note data size
    p_memsz = struct.pack("<Q", 0)
    p_align = struct.pack("<Q", 4)

    phdr = (
        p_type
        + p_flags
        + p_offset
        + p_vaddr
        + p_paddr
        + p_filesz
        + p_memsz
        + p_align
    )
    assert len(phdr) == 56

    note_header = struct.pack("<III", 5, 136, 3)  # NT_PRPSINFO
    note_name = b"CORE\x00" + b"\x00" * 3
    note_desc = bytearray(136)
    note_desc[40:45] = b"lina\x00"

    note_data = note_header + note_name + note_desc
    assert len(note_data) == 156

    # Padding up to byte 512
    current_len = len(elf_header) + len(phdr) + len(note_data)
    pad = b"\x00" * (512 - current_len)

    patterns = (
        b"Cisco Adaptive Security Appliance Software Version 9.14.1.6\x00"
        b"   TCP 10.0.0.1:1234 10.0.1.2:443, idle 0:00:01, bytes 1024, flags UIO\x00"
        b"access-list OUTSIDE_IN extended permit tcp any host 10.0.0.1 eq 443\x00"
        b"show conn\x00enable\x00configure terminal\x00show run\x00"
        b"snmp-server community public RO\x00"
        b"hostname ASA-FW-01\x00"
    )

    full_data = elf_header + phdr + note_data + pad + patterns
    target_size = 512 * 1024
    if len(full_data) < target_size:
        full_data += b"\x00" * (target_size - len(full_data))

    assert len(full_data) == 524288

    out_path = FIXTURES_DIR / "mock_cisco_asa_lina.bin"
    out_path.write_bytes(full_data)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(full_data)} bytes)")


def generate_cisco_iosxe() -> None:
    """Generate mock_cisco_iosxe.bin (ELF binary with IOS XE string identifiers)."""
    buf = bytearray(512 * 1024)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    buf[0 : len(e_ident)] = e_ident
    banner1 = b"Cisco IOS XE Software, Version 17.3.1\x00"
    banner2 = b"IOSd\x00"

    buf[0x10 : 0x10 + len(banner1)] = banner1
    buf[0x200 : 0x200 + len(banner2)] = banner2

    out_path = FIXTURES_DIR / "mock_cisco_iosxe.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_elf_with_msr_note() -> None:
    """Generate mock_elf_msr_note.bin (ELF core dump with NT_X86_MSR note)."""
    # 64-byte ELF header
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = struct.pack("<H", 4)      # ET_CORE = 4
    e_machine = struct.pack("<H", 62)  # EM_X86_64 = 62
    e_version = struct.pack("<I", 1)
    e_entry = struct.pack("<Q", 0)
    e_phoff = struct.pack("<Q", 64)    # PHDR at offset 64
    e_shoff = struct.pack("<Q", 64 + 56 + 36)  # SHDR after note data
    e_flags = struct.pack("<I", 0)
    e_ehsize = struct.pack("<H", 64)
    e_phentsize = struct.pack("<H", 56)
    e_phnum = struct.pack("<H", 1)
    e_shentsize = struct.pack("<H", 64)
    e_shnum = struct.pack("<H", 2)     # NULL + NOTE section
    e_shstrndx = struct.pack("<H", 0)

    elf_header = (
        e_ident
        + e_type
        + e_machine
        + e_version
        + e_entry
        + e_phoff
        + e_shoff
        + e_flags
        + e_ehsize
        + e_phentsize
        + e_phnum
        + e_shentsize
        + e_shnum
        + e_shstrndx
    )
    assert len(elf_header) == 64

    # 56-byte PHDR
    phdr = struct.pack("<IIQQQQQQ", 4, 0, 120, 0, 0, 36, 0, 4)

    # Note payload: 12 bytes note header + 8 bytes name + 16 bytes desc = 36 bytes
    note_header = struct.pack("<III", 6, 16, 0x202)  # namesz=6, descsz=16, type=0x202 (NT_X86_MSR)
    note_name = b"LINUX\x00\x00\x00"
    note_desc = struct.pack("<IQ", 0x982, 1) + b"\x00" * 4  # 12 bytes MSR entry + 4 bytes pad = 16 bytes
    note_data = note_header + note_name + note_desc
    assert len(note_data) == 36

    # Section 0: NULL
    shdr0 = b"\x00" * 64
    # Section 1: SHT_NOTE (sh_type=7, sh_offset=120, sh_size=36, sh_addralign=4)
    shdr1 = struct.pack("<IIQQQQIIQQ", 0, 7, 0, 0, 120, 36, 0, 0, 4, 0)

    full_data = elf_header + phdr + note_data + shdr0 + shdr1
    if len(full_data) < 4096:
        full_data += b"\x00" * (4096 - len(full_data))

    out_path = FIXTURES_DIR / "mock_elf_msr_note.bin"
    out_path.write_bytes(full_data)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(full_data)} bytes)")


def generate_pml4_raw_dram() -> None:
    """Generate mock_pml4_dram.bin (2MB flat binary with x86_64 PML4 page table chain)."""
    size = 2 * 1024 * 1024
    buf = bytearray(size)

    # For vaddr 0xffff888000005000:
    # pml4i = 0x111, pdpti = 0x0, pdi = 0x0, pti = 0x5
    # Offset 0x1000 (PML4 table): Entry at index 0x111 (273)
    # Offset in buffer = 0x1000 + 0x111 * 8 = 0x1888
    buf[0x1888 : 0x1890] = struct.pack("<Q", 0x2000 | 0x1)  # Present, points to PDPT at 0x2000

    # Offset 0x2000 (PDPT table): Entry at index 0x0 (0)
    # Offset in buffer = 0x2000 + 0x0 * 8 = 0x2000
    buf[0x2000 : 0x2008] = struct.pack("<Q", 0x3000 | 0x1)  # Present, points to PD at 0x3000

    # Offset 0x3000 (PD table): Entry at index 0x0 (0)
    # Offset in buffer = 0x3000 + 0x0 * 8 = 0x3000
    buf[0x3000 : 0x3008] = struct.pack("<Q", 0x4000 | 0x1)  # Present, points to PT at 0x4000

    # Offset 0x4000 (PT table): Entry at index 0x5 (5)
    # Offset in buffer = 0x4000 + 0x5 * 8 = 0x4028
    buf[0x4028 : 0x4030] = struct.pack("<Q", 0x5000 | 0x1)  # Present, points to Page at 0x5000

    # Offset 0x5000 (Page data): First 8 bytes
    buf[0x5000 : 0x5008] = struct.pack("<Q", 0xDEADBEEFCAFEBABE)

    # Offset 0x8000: IDT descriptor for KASLR scan
    # Limit: 0x0FFF at offset 0 (bytes 0-1)
    # Base: 0xFFFF800000000000 at offset 2 (bytes 2-9)
    buf[0x8000 : 0x8002] = struct.pack("<H", 0x0FFF)
    buf[0x8002 : 0x800A] = struct.pack("<Q", 0xFFFF800000000000)

    out_path = FIXTURES_DIR / "mock_pml4_dram.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_pml5_dram() -> None:
    """Generate mock_pml5_dram.bin (64MB flat binary with PML5 5-level paging chain)."""
    size = 64 * 1024 * 1024
    buf = bytearray(size)

    # Candidate 1: Page 0 (CR3 0x0) index 511 points to physical 0x1000
    # Offset in buffer = 511 * 8 = 4088
    buf[4088:4096] = struct.pack("<Q", 0x1000 | 0x1)

    # Candidate 2: Page at 0x3000 index 511
    buf[0x3000 + 4088 : 0x3000 + 4096] = struct.pack("<Q", 0x1000 | 0x1)

    # Candidate 3: Page at 0x4000 index 511
    buf[0x4000 + 4088 : 0x4000 + 4096] = struct.pack("<Q", 0x1000 | 0x1)

    # Offset 0x1000 (PML4 table): Entry at index 256 (0x100) points to PDPT at 0x2000
    buf[0x1000 + 256 * 8 : 0x1000 + 256 * 8 + 8] = struct.pack("<Q", 0x2000 | 0x1)

    # Offset 0x2000 (PDPT table): Entry at index 0 points to PD at 0x5000
    buf[0x2000 : 0x2008] = struct.pack("<Q", 0x5000 | 0x1)

    # Offset 0x5000 (PD table): 2MB huge page entry (bit 7 set) pointing to 0x600000
    buf[0x5000 : 0x5008] = struct.pack("<Q", 0x600000 | 0x81)

    # Offset 0x8000: IDT descriptor for KASLR scan
    buf[0x8000 : 0x8002] = struct.pack("<H", 0x0FFF)
    buf[0x8002 : 0x800A] = struct.pack("<Q", 0xFFFF800000000000)

    out_path = FIXTURES_DIR / "mock_pml5_dram.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_kpti_dram() -> None:
    """Generate mock_kpti_dram.bin (16MB flat binary with KPTI dual-PGD layout)."""
    size = 16 * 1024 * 1024
    buf = bytearray(size)

    # IDT descriptor at 0x2000 so _scan_kaslr_base finds detected_cr3_phys = 0x2000
    buf[0x2000 : 0x2002] = struct.pack("<H", 0x0FFF)
    buf[0x2002 : 0x200A] = struct.pack("<Q", 0xFFFF800000000000)

    # Kernel CR3 at detected_cr3_phys + 0x1000 = 0x3000
    # Entry 511 (offset 4088) present bit set pointing to 0x4000
    buf[0x3000 + 4088 : 0x3000 + 4096] = struct.pack("<Q", 0x4000 | 0x1)

    # Map vaddr 0xFFFF800000005000 in kernel PML4 (0x3000):
    # pml4i = (0xFFFF800000005000 >> 39) & 0x1FF = 0x100 = 256
    # 0x3000 + 256 * 8 = 0x3800 points to PDPT at 0x4000
    buf[0x3800 : 0x3808] = struct.pack("<Q", 0x4000 | 0x1)

    # PDPT at 0x4000: entry 0 points to PD at 0x5000
    buf[0x4000 : 0x4008] = struct.pack("<Q", 0x5000 | 0x1)

    # PD at 0x5000: entry 0 points to 2MB huge page at 0x200000 | 0x81
    buf[0x5000 : 0x5008] = struct.pack("<Q", 0x200000 | 0x81)

    # Page data at 0x205000
    secret_bytes = b"KPTI_KERNEL_OK!"
    buf[0x205000 : 0x205000 + len(secret_bytes)] = secret_bytes

    out_path = FIXTURES_DIR / "mock_kpti_dram.bin"
    out_path.write_bytes(buf)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_elf_nt_file() -> None:
    """Generate mock_elf_nt_file.bin (ELF64 ET_CORE with NT_FILE note)."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = struct.pack("<H", 4)      # ET_CORE = 4
    e_machine = struct.pack("<H", 62)  # EM_X86_64 = 62
    e_version = struct.pack("<I", 1)
    e_entry = struct.pack("<Q", 0)
    e_phoff = struct.pack("<Q", 64)    # PHDR at offset 64
    e_shoff = struct.pack("<Q", 0)
    e_flags = struct.pack("<I", 0)
    e_ehsize = struct.pack("<H", 64)
    e_phentsize = struct.pack("<H", 56)
    e_phnum = struct.pack("<H", 1)
    e_shentsize = struct.pack("<H", 64)
    e_shnum = struct.pack("<H", 0)
    e_shstrndx = struct.pack("<H", 0)

    elf_header = (
        e_ident
        + e_type
        + e_machine
        + e_version
        + e_entry
        + e_phoff
        + e_shoff
        + e_flags
        + e_ehsize
        + e_phentsize
        + e_phnum
        + e_shentsize
        + e_shnum
        + e_shstrndx
    )
    assert len(elf_header) == 64

    # NT_FILE body
    count = 1
    page_size = 0x1000
    triplets = struct.pack("<QQQ", 0xFFFFFFFF81000000, 0xFFFFFFFF82000000, 0x10)
    filename = b"vmlinux\x00"
    desc = struct.pack("<QQ", count, page_size) + triplets + filename

    namesz = 5  # "CORE\x00"
    descsz = len(desc)
    nt_type = 0x46494C45  # NT_FILE ('FILE' in ASCII)
    note_header = struct.pack("<III", namesz, descsz, nt_type)
    note_name = b"CORE\x00\x00\x00\x00"  # 8 bytes padded
    note_data = note_header + note_name + desc

    # 56-byte PHDR
    phdr = struct.pack("<IIQQQQQQ", 4, 0, 120, 0, 0, len(note_data), 0, 4)
    assert len(phdr) == 56

    full_data = elf_header + phdr + note_data
    if len(full_data) < 4096:
        full_data += b"\x00" * (4096 - len(full_data))

    out_path = FIXTURES_DIR / "mock_elf_nt_file.bin"
    out_path.write_bytes(full_data)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(full_data)} bytes)")


def generate_cisco_asa_lina_structs() -> None:
    """Generate mock_cisco_asa_lina_structs.bin (ELF64 ET_CORE with ASA 9.14 structs)."""
    size = 512 * 1024
    buf = bytearray(size)

    # ELF64 header: e_phoff=64, e_phnum=2 (PT_NOTE + PT_LOAD)
    elf_header = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        + struct.pack("<H", 4)      # ET_CORE
        + struct.pack("<H", 62)     # EM_X86_64
        + struct.pack("<I", 1)
        + struct.pack("<Q", 0)
        + struct.pack("<Q", 64)     # e_phoff
        + struct.pack("<Q", 0)
        + struct.pack("<I", 0)
        + struct.pack("<H", 64)
        + struct.pack("<H", 56)
        + struct.pack("<H", 2)      # e_phnum = 2
        + struct.pack("<H", 64)
        + struct.pack("<H", 0)
        + struct.pack("<H", 0)
    )
    buf[0:64] = elf_header

    # Note at 0x100 (156 bytes)
    note_header = struct.pack("<III", 5, 136, 3)
    note_name = b"CORE\x00\x00\x00\x00"
    note_desc = bytearray(136)
    struct.pack_into("<i", note_desc, 24, 100)  # pid=100
    struct.pack_into("<i", note_desc, 28, 1)    # ppid=1
    note_desc[40:45] = b"lina\x00"
    note_data = note_header + note_name + bytes(note_desc)
    buf[0x100 : 0x100 + len(note_data)] = note_data

    # PHDR 0: PT_NOTE (type=4) at offset 0x100
    buf[64:120] = struct.pack("<IIQQQQQQ", 4, 0, 0x100, 0, 0, len(note_data), 0, 4)
    # PHDR 1: PT_LOAD (type=1) mapping VA 0x400000 at file offset 0x1000, filesz=0x8000, memsz=0x9000 (.bss)
    buf[120:176] = struct.pack("<IIQQQQQQ", 1, 6, 0x1000, 0x400000, 0x400000, 0x8000, 0x9000, 0x1000)

    # Firmware version banner at 0x200
    banner = b"Cisco Adaptive Security Appliance Software Version 9.14.1.6\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # Strings inside PT_LOAD (VA = 0x400000 + (phys - 0x1000))
    # phys 0x1100 -> VA 0x400100: "outside"
    # phys 0x1120 -> VA 0x400120: "inside"
    # phys 0x1140 -> VA 0x400140: "Allow HTTPS inbound"
    # phys 0x1180 -> VA 0x400180: "TopSecretASAPSK99"
    # phys 0x11B0 -> VA 0x4001B0: "CN=asa-vpn.example.com"
    buf[0x1100:0x1108] = b"outside\x00"
    buf[0x1120:0x1127] = b"inside\x00"
    buf[0x1140:0x1154] = b"Allow HTTPS inbound\x00"
    buf[0x1180:0x1192] = b"TopSecretASAPSK99\x00"
    buf[0x11B0:0x11C7] = b"CN=asa-vpn.example.com\x00"

    # conn_t node 1 at phys 0x2000 (VA 0x401000) -> next_va 0x402000 (phys 0x3000)
    struct.pack_into("<I", buf, 0x2000, 0x434F4E4E)
    struct.pack_into("<I", buf, 0x2004, 1001)
    struct.pack_into("<B", buf, 0x2008, 6)  # TCP
    buf[0x2010:0x2014] = bytes([10, 0, 0, 10])
    struct.pack_into(">H", buf, 0x2014, 51234)
    buf[0x2016:0x201A] = bytes([198, 51, 100, 20])
    struct.pack_into(">H", buf, 0x201A, 443)
    struct.pack_into("<I", buf, 0x201C, 0x12)  # ESTABLISHED | INBOUND
    struct.pack_into("<Q", buf, 0x2020, 4096)
    struct.pack_into("<Q", buf, 0x2028, 8192)
    struct.pack_into("<I", buf, 0x2030, 1700000000)
    struct.pack_into("<B", buf, 0x2038, 1)
    struct.pack_into("<B", buf, 0x2039, 2)
    struct.pack_into("<Q", buf, 0x2040, 0x402000)
    struct.pack_into("<Q", buf, 0x2048, 0x400100)
    struct.pack_into("<Q", buf, 0x2050, 0x400120)

    # conn_t node 2 at phys 0x3000 (VA 0x402000) -> next_va 0
    struct.pack_into("<I", buf, 0x3000, 0x434F4E4E)
    struct.pack_into("<I", buf, 0x3004, 1002)
    struct.pack_into("<B", buf, 0x3008, 17)  # UDP
    buf[0x3010:0x3014] = bytes([10, 0, 0, 11])
    struct.pack_into(">H", buf, 0x3014, 5353)
    buf[0x3016:0x301A] = bytes([8, 8, 8, 8])
    struct.pack_into(">H", buf, 0x301A, 53)
    struct.pack_into("<I", buf, 0x301C, 0x01)  # UIO
    struct.pack_into("<Q", buf, 0x3020, 128)
    struct.pack_into("<Q", buf, 0x3028, 256)
    struct.pack_into("<I", buf, 0x3030, 1700000100)
    struct.pack_into("<B", buf, 0x3038, 2)
    struct.pack_into("<B", buf, 0x3039, 1)
    struct.pack_into("<Q", buf, 0x3040, 0)
    struct.pack_into("<Q", buf, 0x3048, 0x400120)
    struct.pack_into("<Q", buf, 0x3050, 0x400100)

    # ace_t node 1 at phys 0x2200 (VA 0x401200) -> next_va 0x402200 (phys 0x3200)
    struct.pack_into("<I", buf, 0x2200, 0x41434554)
    struct.pack_into("<B", buf, 0x2204, 1)  # permit
    struct.pack_into("<B", buf, 0x2205, 6)  # tcp
    buf[0x2208:0x2212] = b"OUTSIDE_IN"
    buf[0x2220:0x2224] = bytes([0, 0, 0, 0])
    buf[0x2224:0x2228] = bytes([0, 0, 0, 0])
    buf[0x2228:0x222C] = bytes([10, 0, 0, 5])
    buf[0x222C:0x2230] = bytes([255, 255, 255, 255])
    struct.pack_into(">H", buf, 0x2230, 0)
    struct.pack_into(">H", buf, 0x2232, 443)
    struct.pack_into("<I", buf, 0x2234, 42)
    struct.pack_into("<Q", buf, 0x2238, 0x400140)
    struct.pack_into("<Q", buf, 0x2240, 0x402200)

    # ace_t node 2 at phys 0x3200 (VA 0x402200) -> next_va 0
    struct.pack_into("<I", buf, 0x3200, 0x41434554)
    struct.pack_into("<B", buf, 0x3204, 2)  # deny
    struct.pack_into("<B", buf, 0x3205, 0)  # ip
    buf[0x3208:0x3212] = b"OUTSIDE_IN"
    struct.pack_into("<I", buf, 0x3234, 9)
    struct.pack_into("<Q", buf, 0x3238, 0)
    struct.pack_into("<Q", buf, 0x3240, 0)

    # vpn_session_t at phys 0x2400 (VA 0x401400)
    struct.pack_into("<I", buf, 0x2400, 0x56504E53)
    struct.pack_into("<B", buf, 0x2404, 2)  # IKEv2
    struct.pack_into("<B", buf, 0x2405, 1)  # PSK
    struct.pack_into("<B", buf, 0x2406, 3)  # AES-256-GCM
    struct.pack_into("<B", buf, 0x2407, 4)  # AEAD
    buf[0x2408:0x240C] = bytes([203, 0, 113, 50])
    buf[0x240C:0x2410] = bytes([198, 51, 100, 1])
    struct.pack_into("<I", buf, 0x2410, 1700000200)
    struct.pack_into("<Q", buf, 0x2418, 0x400180)
    struct.pack_into("<Q", buf, 0x2420, 0x4001B0)
    struct.pack_into("<Q", buf, 0x2428, 0)

    # lina_thread_t node 1 at phys 0x2600 (VA 0x401600) -> next_va 0x402600 (phys 0x3600)
    struct.pack_into("<I", buf, 0x2600, 0x4C494E41)
    struct.pack_into("<I", buf, 0x2604, 101)
    struct.pack_into("<I", buf, 0x2608, 100)
    struct.pack_into("<I", buf, 0x260C, 1)
    struct.pack_into("<B", buf, 0x2610, 0)  # RUNNING
    buf[0x2614:0x2621] = b"lina_worker_0"
    struct.pack_into("<Q", buf, 0x2628, 0x7F0010000000)
    struct.pack_into("<Q", buf, 0x2630, 65536)
    struct.pack_into("<Q", buf, 0x2638, 0x402600)

    # lina_thread_t node 2 at phys 0x3600 (VA 0x402600) -> next_va 0
    struct.pack_into("<I", buf, 0x3600, 0x4C494E41)
    struct.pack_into("<I", buf, 0x3604, 102)
    struct.pack_into("<I", buf, 0x3608, 100)
    struct.pack_into("<I", buf, 0x360C, 1)
    struct.pack_into("<B", buf, 0x3610, 1)  # SLEEPING
    buf[0x3614:0x3621] = b"lina_worker_1"
    struct.pack_into("<Q", buf, 0x3628, 0x7F0010020000)
    struct.pack_into("<Q", buf, 0x3630, 65536)
    struct.pack_into("<Q", buf, 0x3638, 0)

    out_path = FIXTURES_DIR / "mock_cisco_asa_lina_structs.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def _make_elf64_with_pt_load(size: int, load_vaddr: int, load_offset: int, load_filesz: int) -> bytearray:
    """Create a minimal ELF64 ET_CORE buffer with a single PT_LOAD segment."""
    buf = bytearray(size)
    elf_header = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        + struct.pack("<H", 4)      # ET_CORE
        + struct.pack("<H", 62)     # EM_X86_64
        + struct.pack("<I", 1)
        + struct.pack("<Q", 0)
        + struct.pack("<Q", 64)     # e_phoff
        + struct.pack("<Q", 0)
        + struct.pack("<I", 0)
        + struct.pack("<H", 64)
        + struct.pack("<H", 56)
        + struct.pack("<H", 1)      # e_phnum = 1
        + struct.pack("<H", 64)
        + struct.pack("<H", 0)
        + struct.pack("<H", 0)
    )
    buf[0:64] = elf_header
    buf[64:120] = struct.pack(
        "<IIQQQQQQ", 1, 6, load_offset, load_vaddr, load_vaddr, load_filesz, load_filesz, 0x1000
    )
    return buf


def generate_cisco_ftd() -> None:
    """Generate mock_cisco_ftd.bin (ELF64 with FTD banner, Snort rules, and flows)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x500000, 0x1000, 0x8000)
    banner = b"Cisco Firepower Threat Defense 7.2.0\x00SFDataCorrelator\x00Snort\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # snort_rule_t at phys 0x2000 (VA 0x501000) -> next_va 0x502000 (phys 0x3000)
    struct.pack_into("<I", buf, 0x2000, 0x534E5254)
    struct.pack_into("<I", buf, 0x2004, 1)
    struct.pack_into("<I", buf, 0x2008, 1000001)
    struct.pack_into("<I", buf, 0x200C, 3)
    struct.pack_into("<B", buf, 0x2010, 2)  # drop
    struct.pack_into("<B", buf, 0x2011, 6)  # tcp
    buf[0x2014:0x2023] = b"trojan-activity"
    buf[0x2028:0x2047] = b"ET MALWARE Cobalt Strike Beacon"
    struct.pack_into("<Q", buf, 0x2050, 0x502000)

    struct.pack_into("<I", buf, 0x3000, 0x534E5254)
    struct.pack_into("<I", buf, 0x3004, 1)
    struct.pack_into("<I", buf, 0x3008, 1000002)
    struct.pack_into("<I", buf, 0x300C, 1)
    struct.pack_into("<B", buf, 0x3010, 1)  # alert
    struct.pack_into("<B", buf, 0x3011, 17)  # udp
    buf[0x3014:0x3023] = b"attempted-recon"
    buf[0x3028:0x303B] = b"DNS Exfil Suspected"
    struct.pack_into("<Q", buf, 0x3050, 0)

    # ftd_flow_t at phys 0x2200 (VA 0x501200) -> next_va 0x502200 (phys 0x3200)
    struct.pack_into("<I", buf, 0x2200, 0x46544446)
    struct.pack_into("<I", buf, 0x2204, 5001)
    struct.pack_into("<B", buf, 0x2208, 6)  # TCP
    struct.pack_into("<B", buf, 0x2209, 1)  # ALLOW
    buf[0x220C:0x2210] = bytes([10, 10, 1, 5])
    struct.pack_into(">H", buf, 0x2210, 49152)
    buf[0x2212:0x2216] = bytes([93, 184, 216, 34])
    struct.pack_into(">H", buf, 0x2216, 443)
    struct.pack_into("<Q", buf, 0x2218, 1024)
    struct.pack_into("<Q", buf, 0x2220, 4096)
    buf[0x2228:0x222D] = b"https"
    struct.pack_into("<Q", buf, 0x2238, 0x502200)

    struct.pack_into("<I", buf, 0x3200, 0x46544446)
    struct.pack_into("<I", buf, 0x3204, 5002)
    struct.pack_into("<B", buf, 0x3208, 17)  # UDP
    struct.pack_into("<B", buf, 0x3209, 2)   # BLOCK
    buf[0x320C:0x3210] = bytes([10, 10, 1, 8])
    struct.pack_into(">H", buf, 0x3210, 51000)
    buf[0x3212:0x3216] = bytes([1, 1, 1, 1])
    struct.pack_into(">H", buf, 0x3216, 53)
    struct.pack_into("<Q", buf, 0x3218, 64)
    struct.pack_into("<Q", buf, 0x3220, 0)
    buf[0x3228:0x322B] = b"dns"
    struct.pack_into("<Q", buf, 0x3238, 0)

    out_path = FIXTURES_DIR / "mock_cisco_ftd.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_cisco_nxos() -> None:
    """Generate mock_cisco_nxos.bin (ELF64 with NX-OS banners, CLI, and SNMP)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x500000, 0x1000, 0x4000)
    strings = (
        b"Cisco Nexus Operating System 9.3(10)\x00"
        b"/isan/bin/\x00"
        b"Wind River Linux\x00"
        b"show interface brief\x00"
        b"show vpc\x00"
        b"snmp-server community nxos_secret RO\x00"
    )
    buf[0x200 : 0x200 + len(strings)] = strings

    out_path = FIXTURES_DIR / "mock_cisco_nxos.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_paloalto_panos() -> None:
    """Generate mock_paloalto_panos.bin (ELF64 with PAN-OS banners and structs)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"Palo Alto Networks PanOS 10.2.3\x00/opt/pancfg/\x00pan_task\x00panflow\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # pan_session_t at phys 0x2000 (VA 0x601000) -> next_va 0x602000 (phys 0x3000)
    struct.pack_into("<I", buf, 0x2000, 0x50414E53)
    struct.pack_into("<I", buf, 0x2004, 7001)
    struct.pack_into("<B", buf, 0x2008, 6)
    buf[0x200C:0x2010] = bytes([172, 16, 10, 4])
    struct.pack_into(">H", buf, 0x2010, 44123)
    buf[0x2012:0x2016] = bytes([198, 51, 100, 44])
    struct.pack_into(">H", buf, 0x2016, 443)
    struct.pack_into("<I", buf, 0x2018, 1)  # ssl
    struct.pack_into("<Q", buf, 0x2020, 2048)
    struct.pack_into("<Q", buf, 0x2028, 8192)
    struct.pack_into("<I", buf, 0x2030, 1700001000)
    buf[0x2034:0x2039] = b"trust"
    buf[0x2040:0x2047] = b"untrust"
    buf[0x204C:0x2055] = b"allow-web"
    struct.pack_into("<Q", buf, 0x2058, 0x602000)

    struct.pack_into("<I", buf, 0x3000, 0x50414E53)
    struct.pack_into("<I", buf, 0x3004, 7002)
    struct.pack_into("<B", buf, 0x3008, 17)
    buf[0x300C:0x3010] = bytes([172, 16, 10, 5])
    struct.pack_into(">H", buf, 0x3010, 51200)
    buf[0x3012:0x3016] = bytes([8, 8, 4, 4])
    struct.pack_into(">H", buf, 0x3016, 53)
    struct.pack_into("<I", buf, 0x3018, 4)  # dns
    struct.pack_into("<Q", buf, 0x3020, 128)
    struct.pack_into("<Q", buf, 0x3028, 256)
    struct.pack_into("<I", buf, 0x3030, 1700001010)
    buf[0x3034:0x3039] = b"trust"
    buf[0x3040:0x3047] = b"untrust"
    buf[0x304C:0x3055] = b"allow-dns"
    struct.pack_into("<Q", buf, 0x3058, 0)

    # pan_policy_t at phys 0x2200 (VA 0x601200)
    struct.pack_into("<I", buf, 0x2200, 0x50414E50)
    struct.pack_into("<B", buf, 0x2204, 1)  # allow
    buf[0x2208:0x2211] = b"allow-web"
    buf[0x2220:0x2225] = b"trust"
    buf[0x2230:0x2237] = b"untrust"
    buf[0x2240:0x224C] = b"web-browsing"
    buf[0x2250:0x2256] = b"strict"
    struct.pack_into("<Q", buf, 0x2258, 0)

    # pan_threat_log_t at phys 0x2400 (VA 0x601400)
    struct.pack_into("<I", buf, 0x2400, 0x50414E54)
    struct.pack_into("<I", buf, 0x2404, 30001)
    struct.pack_into("<B", buf, 0x2408, 4)  # high
    struct.pack_into("<B", buf, 0x2409, 2)  # drop
    buf[0x240C:0x2410] = bytes([172, 16, 10, 99])
    struct.pack_into(">H", buf, 0x2410, 49999)
    buf[0x2412:0x2416] = bytes([203, 0, 113, 80])
    struct.pack_into(">H", buf, 0x2416, 80)
    struct.pack_into("<I", buf, 0x2418, 1700002000)
    buf[0x241C:0x2428] = b"web-browsing"
    buf[0x2428:0x243E] = b"http://evil.example/c2"
    struct.pack_into("<Q", buf, 0x2450, 0)

    out_path = FIXTURES_DIR / "mock_paloalto_panos.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_ivanti_pulsesecure() -> None:
    """Generate mock_ivanti_pulsesecure.bin (ELF64 with Pulse Secure structs + secrets)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x700000, 0x1000, 0x8000)
    banner = b"Pulse Secure 9.1R11\x00DSConfig.pm\x00/data/runtime/\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # pulse_session_t at phys 0x2000 (VA 0x701000)
    struct.pack_into("<I", buf, 0x2000, 0x50554C53)
    struct.pack_into("<I", buf, 0x2004, 1700003000)
    buf[0x2008:0x200C] = bytes([198, 51, 100, 77])
    buf[0x200C:0x2011] = b"alice"
    buf[0x2020:0x202E] = b"DSID_TEST_0001"
    buf[0x2040:0x2046] = b"CorpAD"
    buf[0x2050:0x2059] = b"VPN-Users"
    buf[0x2060:0x2080] = bytes(range(1, 33))  # Deterministic 32-byte AES-256 key
    struct.pack_into("<Q", buf, 0x2080, 0)

    secret_line = b"ldap-bind-password BindPass!2026\x00"
    buf[0x2400 : 0x2400 + len(secret_line)] = secret_line

    out_path = FIXTURES_DIR / "mock_ivanti_pulsesecure.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_linux_swap() -> None:
    """Generate mock_linux_swap.bin (64 KB Linux SWAPSPACE2 image)."""
    buf = bytearray(65536)
    struct.pack_into("<III", buf, 1024, 1, 15, 0)
    buf[4086:4096] = b"SWAPSPACE2"
    marker = b"SWAP_DISK_PAGE_3_OK!"
    buf[0x3000 : 0x3000 + len(marker)] = marker

    out_path = FIXTURES_DIR / "mock_linux_swap.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_zram_zswap_dram() -> None:
    """Generate mock_zram_zswap_dram.bin (2 MB DRAM with swap, zram, and zswap pages)."""
    import lz4.block
    import zstandard as zstd

    buf = bytearray(2 * 1024 * 1024)

    # PML4 at 0x1000 for 0xFFFF888000001000..4000 (pml4i = 0x111)
    struct.pack_into("<Q", buf, 0x1000 + 0x111 * 8, 0x2000 | 0x1)
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x1)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x1)

    # PML5 at 0x6000 (single entry 511 -> PML4 at 0x1000, used with force_pml5=True)
    struct.pack_into("<Q", buf, 0x6000 + 511 * 8, 0x1000 | 0x1)

    # 4 non-present swap PTEs at PT 0x4000 (indices 1..4)
    struct.pack_into("<Q", buf, 0x4000 + 1 * 8, (1 << 6) | (0 << 1))  # zram lz4_block
    struct.pack_into("<Q", buf, 0x4000 + 2 * 8, (2 << 6) | (0 << 1))  # zram lzo
    struct.pack_into("<Q", buf, 0x4000 + 3 * 8, (3 << 6) | (0 << 1))  # disk swap page 3
    struct.pack_into("<Q", buf, 0x4000 + 4 * 8, (4 << 6) | (1 << 1))  # zswap zstd

    # Compressed payloads
    lz4_payload = lz4.block.compress(b"LZ4_ZRAM_PAGE_OK" * 256, store_size=False)
    buf[0x10000 : 0x10000 + len(lz4_payload)] = lz4_payload

    lzo_payload = bytes.fromhex(
        "0d4c5a4f5f5a52414d5f504147455f4f4b20000000000000000000000000000000"
        "ca3c000002455f4f4b4c5a4f5f5a52414d5f504147455f4f4b110000"
    )
    buf[0x12000 : 0x12000 + len(lzo_payload)] = lzo_payload

    zstd_payload = zstd.ZstdCompressor(level=3).compress(b"ZSTD_ZSWAP_OK!!!" * 256)
    buf[0x14000 : 0x14000 + len(zstd_payload)] = zstd_payload

    # zram_table at 0x16000: ZRAMTBL\x00 + count=2, reserved=0 + two 20B entries
    buf[0x16000:0x16008] = b"ZRAMTBL\x00"
    struct.pack_into("<II", buf, 0x16008, 2, 0)
    struct.pack_into("<IIQBBH", buf, 0x16010, 1, len(lz4_payload), 0x10000, 1, 0, 0)
    struct.pack_into("<IIQBBH", buf, 0x16024, 2, len(lzo_payload), 0x12000, 2, 0, 0)

    # zswap_tree root node at 0x18000 (40 bytes <4sBBHQQQQ)
    struct.pack_into(
        "<4sBBHQQQQ",
        buf,
        0x18000,
        b"ZSWP",
        1,
        3,
        len(zstd_payload),
        4,
        0,
        0,
        0x14000,
    )

    out_path = FIXTURES_DIR / "mock_zram_zswap_dram.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_elf_core_arm64() -> None:
    """Generate mock_elf_core_arm64.bin (64 KB ELF64 AArch64 core dump with page tables)."""
    buf = bytearray(65536)

    # ELF64 LE ET_CORE (4), EM_AARCH64 (183)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    elf_hdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        4,      # e_type = ET_CORE
        183,    # e_machine = EM_AARCH64
        1,      # e_version
        0,      # e_entry
        64,     # e_phoff
        0,      # e_shoff
        0,      # e_flags
        64,     # e_ehsize
        56,     # e_phentsize
        1,      # e_phnum
        64,     # e_shentsize
        0,      # e_shnum
        0,      # e_shstrndx
    )
    buf[0:64] = elf_hdr

    # PT_NOTE (p_type=4) at offset 128
    note_desc = b"KERNELOFFSET=0\nPAGESIZE=4096\n"
    note_hdr = struct.pack("<III", 11, len(note_desc), 0)
    note_name = b"VMCOREINFO\x00\x00"
    note_blob = note_hdr + note_name + note_desc
    phdr = struct.pack("<IIQQQQQQ", 4, 0, 128, 0, 0, len(note_blob), 0, 4)
    buf[64:120] = phdr
    buf[128 : 128 + len(note_blob)] = note_blob

    # Synthetic TCR marker at 0x200: 4KB granule (TG1=0b10), VA_BITS=48 (T1SZ=16)
    tcr_el1 = (0b10 << 30) | (16 << 16)
    ttbr0 = 0x1000
    ttbr1 = 0x2000
    buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", buf, 0x214, tcr_el1, ttbr0, ttbr1)

    # Map kernel VA 0xFFFF000000001000 via TTBR1=0x2000 -> 0x3000 -> 0x4000 -> 0x5000 -> 0x6000
    struct.pack_into("<Q", buf, 0x2000 + 0 * 8, 0x3000 | 0x3)
    struct.pack_into("<Q", buf, 0x3000 + 0 * 8, 0x4000 | 0x3)
    struct.pack_into("<Q", buf, 0x4000 + 0 * 8, 0x5000 | 0x3)
    struct.pack_into("<Q", buf, 0x5000 + 1 * 8, 0x6000 | 0x3)
    msg = b"ARM64_ELF_CORE_OK!"
    buf[0x6000 : 0x6000 + len(msg)] = msg

    out_path = FIXTURES_DIR / "mock_elf_core_arm64.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_arm64_dram() -> None:
    """Generate mock_arm64_dram.bin (256 KB raw ARM64 DRAM with DTB, TBI user & kernel maps)."""
    buf = bytearray(256 * 1024)

    # Flattened DTB header at 0x0
    struct.pack_into(">IIIIII", buf, 0x0, 0xD00DFEED, 256, 40, 200, 16, 17)

    # Synthetic TCR marker at 0x200: 4KB granule, VA_BITS=48, ASID-tagged TTBR0, TTBR1=0x8000
    tcr_el1 = (0b10 << 30) | (16 << 16)
    ttbr0 = 0xABCD000000004000
    ttbr1 = 0x8000
    buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", buf, 0x214, tcr_el1, ttbr0, ttbr1)

    # User VA 0xB400000000001000 (TBI tag 0xB4) via TTBR0=0x4000 -> 0x5000 -> 0x6000 -> 0x7000 -> 0x10000
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x3)
    struct.pack_into("<Q", buf, 0x5000, 0x6000 | 0x3)
    struct.pack_into("<Q", buf, 0x6000, 0x7000 | 0x3)
    struct.pack_into("<Q", buf, 0x7000 + 1 * 8, 0x10000 | 0x3)
    umsg = b"ARM64_USER_TBI_OK!"
    buf[0x10000 : 0x10000 + len(umsg)] = umsg

    # Kernel VA 0xFFFF000000001000 via TTBR1=0x8000 -> 0x9000 -> 0xA000 -> 0xB000 -> 0x11000
    struct.pack_into("<Q", buf, 0x8000, 0x9000 | 0x3)
    struct.pack_into("<Q", buf, 0x9000, 0xA000 | 0x3)
    struct.pack_into("<Q", buf, 0xA000, 0xB000 | 0x3)
    struct.pack_into("<Q", buf, 0xB000 + 1 * 8, 0x11000 | 0x3)
    kmsg = b"ARM64_KERNEL_DRAM_OK!"
    buf[0x11000 : 0x11000 + len(kmsg)] = kmsg

    out_path = FIXTURES_DIR / "mock_arm64_dram.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_windows_pagefile() -> None:
    """Generate mock_windows_pagefile.bin (64 KB Windows pagefile.sys image)."""
    buf = bytearray(65536)
    p2 = b"WIN_PAGEFILE_PAGE_2_OK!"
    p5 = b"WIN_PAGEFILE_PAGE_5_OK!"
    buf[0x2000 : 0x2000 + len(p2)] = p2
    buf[0x5000 : 0x5000 + len(p5)] = p5

    out_path = FIXTURES_DIR / "mock_windows_pagefile.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def _write_win_ustr(buf: bytearray, phys: int, length: int, buf_va: int) -> None:
    """Write a 16-byte Windows _UNICODE_STRING header into buf."""
    struct.pack_into("<HH", buf, phys, length, length + 2)
    struct.pack_into("<Q", buf, phys + 8, buf_va)


def generate_windows_x64() -> None:
    """Generate mock_windows_x64.bin (512 KB Windows x64 DRAM with KDBG, PTEs, EPROCESS, VAD, PEB, Net, Reg)."""
    buf = bytearray(512 * 1024)

    # KDBG header at 0x1000
    buf[0x1010:0x1014] = b"KDBG"
    struct.pack_into("<I", buf, 0x1014, 0x340)
    struct.pack_into("<Q", buf, 0x1018, 0xFFFFF80000000000)
    struct.pack_into("<Q", buf, 0x1048, 0)
    struct.pack_into("<Q", buf, 0x1050, 0xFFFFF80000005000)  # PsActiveProcessHead
    struct.pack_into("<Q", buf, 0x1058, 0x10000)             # SystemDtb
    markers = b"ntoskrnl.exe\x00Windows NT\x00"
    buf[0x1100 : 0x1100 + len(markers)] = markers

    # System PML4 at 0x10000: 0xFFFFF80000000000 has pml4i=496
    struct.pack_into("<Q", buf, 0x10000 + 496 * 8, 0x11000 | 0x1)
    struct.pack_into("<Q", buf, 0x11000, 0x12000 | 0x1)
    struct.pack_into("<Q", buf, 0x12000, 0x13000 | 0x1)

    # System PT at 0x13000
    for pti in (5, 6, 9):
        struct.pack_into("<Q", buf, 0x13000 + pti * 8, (pti * 0x1000 + 0x10000) | 0x1)
    # 0xFFFFF80000020000 -> Hardware PTE -> 0x30000
    struct.pack_into("<Q", buf, 0x13000 + 0x20 * 8, 0x30000 | 0x1)
    # 0xFFFFF80000021000 -> Transition PTE (bit 11=1, bit 10=0, PFN=0x31)
    struct.pack_into("<Q", buf, 0x13000 + 0x21 * 8, (0x31 << 12) | (1 << 11))
    # 0xFFFFF80000022000 -> Software Pagefile PTE (pf_high=2, pf_num=0)
    struct.pack_into("<Q", buf, 0x13000 + 0x22 * 8, 2 << 32)
    # 0xFFFFF80000023000 -> DemandZero PTE (pf_high=0, bit 5 protection)
    struct.pack_into("<Q", buf, 0x13000 + 0x23 * 8, 0x20)
    # 0xFFFFF80000024000 -> Prototype PTE (bit 10=1)
    struct.pack_into("<Q", buf, 0x13000 + 0x24 * 8, (1 << 10) | (0x31 << 12))

    buf[0x30000 : 0x30000 + 14] = b"WIN_HW_PTE_OK!"
    buf[0x31000 : 0x31000 + 17] = b"WIN_TRANS_PTE_OK!"

    # PsActiveProcessHead at 0x15000 (VA 0xFFFFF80000005000) -> notepad EPROCESS.ActiveProcessLinks (VA 0xFFFFF80000006458)
    struct.pack_into("<QQ", buf, 0x15000, 0xFFFFF80000006458, 0xFFFFF80000006458)

    # Proc pool block at 0x16000 (payload at 0x16010, VA 0xFFFFF80000006010)
    buf[0x16002] = 0x90  # block_size = 0x900
    buf[0x16003] = 0x02  # non-zero pool_type
    buf[0x16004:0x16008] = b"Proc"
    ep = 0x16010
    struct.pack_into("<Q", buf, ep + 0x28, 0x20000)              # DTB
    struct.pack_into("<Q", buf, ep + 0x280, 0x21000)             # UserDTB -> KVA Shadow
    struct.pack_into("<Q", buf, ep + 0x440, 1024)                # PID
    struct.pack_into("<QQ", buf, ep + 0x448, 0xFFFFF80000005000, 0xFFFFF80000005000)
    struct.pack_into("<Q", buf, ep + 0x540, 4)                   # PPID
    struct.pack_into("<Q", buf, ep + 0x550, 0x0000000000100000)  # PEB
    buf[ep + 0x5A8 : ep + 0x5A8 + 12] = b"notepad.exe\x00"
    struct.pack_into("<Q", buf, ep + 0x7D8, 0xFFFFF80000009000)  # VadRoot

    # Protected DKOM Pro\xe3 pool block at 0x17000 (unlinked malware.exe, PID 2048)
    buf[0x17002] = 0x70  # block_size = 0x700
    buf[0x17003] = 0x02
    buf[0x17004:0x17008] = b"Pro\xe3"
    ep2 = 0x17010
    struct.pack_into("<Q", buf, ep2 + 0x28, 0x20000)
    struct.pack_into("<Q", buf, ep2 + 0x440, 2048)
    struct.pack_into("<Q", buf, ep2 + 0x540, 1024)
    buf[ep2 + 0x5A8 : ep2 + 0x5A8 + 12] = b"malware.exe\x00"

    # Network pool blocks at 0x18000, 0x18100, 0x18200
    for net_off, tag, af, state, lp, rp, pid, lip, rip in (
        (0x18000, b"TcpE", 2, 4, 49152, 443, 1024, bytes([10, 1, 2, 3]), bytes([93, 184, 216, 34])),
        (0x18100, b"TcpL", 2, 1, 3389, 0, 1024, bytes([10, 1, 2, 3]), bytes([0, 0, 0, 0])),
        (0x18200, b"UdpA", 2, 0, 5353, 0, 1024, bytes([10, 1, 2, 3]), bytes([0, 0, 0, 0])),
    ):
        buf[net_off + 2] = 0x06  # block_size = 0x60
        buf[net_off + 3] = 0x02
        buf[net_off + 4 : net_off + 8] = tag
        pay = net_off + 16
        struct.pack_into("<HB", buf, pay, af, state)
        struct.pack_into(">HH", buf, pay + 4, lp, rp)
        struct.pack_into("<I", buf, pay + 8, pid)
        buf[pay + 16 : pay + 16 + 4] = lip
        buf[pay + 32 : pay + 32 + 4] = rip

    # VAD tree at 0x19000 (VA 0xFFFFF80000009000)
    # Root: RWX private unbacked (prot=6, private=1, vad_type=0)
    struct.pack_into("<QQ", buf, 0x19000, 0, 0xFFFFF80000009100)
    struct.pack_into("<II", buf, 0x19018, 0x00000200, 0x0000020F)
    struct.pack_into("<BB", buf, 0x19020, 0x2, 0x2)
    struct.pack_into("<I", buf, 0x19030, (6 << 3) | (1 << 15))

    # Child: VadImageMap (prot=3, private=0, vad_type=2) at 0x110000..0x11FFFF
    struct.pack_into("<QQ", buf, 0x19100, 0, 0)
    struct.pack_into("<II", buf, 0x19118, 0x110, 0x11F)
    struct.pack_into("<I", buf, 0x19130, (3 << 3) | 2)
    evil_path = "\\Windows\\System32\\evil_unlinked.dll".encode("utf-16-le")
    buf[0x19200 : 0x19200 + len(evil_path)] = evil_path
    _write_win_ustr(buf, 0x19148, len(evil_path), 0xFFFFF80000009200)

    # notepad.exe user PML4 at 0x20000 mapping 0x100000..0x103000 -> 0x24000..0x27000
    struct.pack_into("<Q", buf, 0x20000, 0x21000 | 0x1)
    struct.pack_into("<Q", buf, 0x21000, 0x22000 | 0x1)
    struct.pack_into("<Q", buf, 0x22000, 0x23000 | 0x1)
    for idx, phys in ((0x100, 0x24000), (0x101, 0x25000), (0x102, 0x26000), (0x103, 0x27000)):
        struct.pack_into("<Q", buf, 0x23000 + idx * 8, phys | 0x1)

    # PEB at 0x24000 (VA 0x100000) -> Ldr = 0x101000
    struct.pack_into("<Q", buf, 0x24018, 0x101000)
    # PEB_LDR_DATA at 0x25000 (VA 0x101000)
    struct.pack_into("<Q", buf, 0x25010, 0x102000)  # InLoadOrderModuleList -> entry 1
    struct.pack_into("<Q", buf, 0x25020, 0x102010)  # InMemoryOrderModuleList -> entry 1 + 0x10

    # Entry 1 at 0x26000 (VA 0x102000): kernel32.dll (in both InLoad and InMemory)
    struct.pack_into("<Q", buf, 0x26000, 0x101010)  # InLoadOrderLinks.Flink -> head
    struct.pack_into("<Q", buf, 0x26010, 0x102110)  # InMemoryOrderLinks.Flink -> entry 2 + 0x10
    struct.pack_into("<Q", buf, 0x26030, 0x108000)  # DllBase
    struct.pack_into("<I", buf, 0x26040, 0x10000)
    k32_base = "kernel32.dll".encode("utf-16-le")
    k32_full = "C:\\Windows\\System32\\kernel32.dll".encode("utf-16-le")
    buf[0x27000 : 0x27000 + len(k32_base)] = k32_base
    buf[0x27100 : 0x27100 + len(k32_full)] = k32_full
    _write_win_ustr(buf, 0x26048, len(k32_full), 0x103100)
    _write_win_ustr(buf, 0x26058, len(k32_base), 0x103000)

    # Entry 2 at 0x26100 (VA 0x102100): evil_unlinked.dll (ONLY in InMemoryOrder!)
    struct.pack_into("<Q", buf, 0x26110, 0x101020)  # InMemoryOrderLinks.Flink -> head
    struct.pack_into("<Q", buf, 0x26130, 0x110000)  # DllBase matches VadImageMap
    struct.pack_into("<I", buf, 0x26140, 0x10000)
    evil_base = "evil_unlinked.dll".encode("utf-16-le")
    buf[0x27200 : 0x27200 + len(evil_base)] = evil_base
    _write_win_ustr(buf, 0x26158, len(evil_base), 0x103200)

    # Registry hive (regf at 0x28000, hbin at 0x29000)
    buf[0x28000:0x28004] = b"regf"
    struct.pack_into("<I", buf, 0x28024, 0x20)
    sam_name = "SAM".encode("utf-16-le")
    buf[0x28030 : 0x28030 + len(sam_name)] = sam_name

    buf[0x29000:0x29004] = b"hbin"
    struct.pack_into("<II", buf, 0x29004, 0, 0x1000)
    # Cell 1 at 0x29020: nk cell (allocated -0x70)
    struct.pack_into("<i", buf, 0x29020, -0x70)
    buf[0x29024:0x29026] = b"nk"
    struct.pack_into("<II", buf, 0x29024 + 0x24, 1, 0x100)
    struct.pack_into("<H", buf, 0x29024 + 0x4C, 13)
    buf[0x29024 + 0x50 : 0x29024 + 0x5D] = b"ControlSet001"
    # Cell 2 at 0x29090: vk cell (allocated -0x30) for DefaultPassword
    struct.pack_into("<i", buf, 0x29090, -0x30)
    buf[0x29094:0x29096] = b"vk"
    struct.pack_into("<HIII", buf, 0x29094 + 0x02, 15, 28, 0x100, 1)
    buf[0x29094 + 0x14 : 0x29094 + 0x14 + 15] = b"DefaultPassword"
    # Data cell at 0x29100
    struct.pack_into("<i", buf, 0x29100, -0x30)
    pw_bytes = "WinSecret!2026".encode("utf-16-le")
    buf[0x29104 : 0x29104 + len(pw_bytes)] = pw_bytes

    out_path = FIXTURES_DIR / "mock_windows_x64.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_windows_crashdump() -> None:
    """Generate mock_windows_crashdump.bin (64 KB PAGEDU64 dump with non-zero base runs)."""
    buf = bytearray(65536)
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, 19045)
    struct.pack_into("<Q", buf, 0x10, 0x10000)               # DirectoryTableBase (GPA)
    struct.pack_into("<Q", buf, 0x20, 0xFFFFF80000001000)    # KdDebuggerDataBlock
    struct.pack_into("<IIQ", buf, 0x88, 2, 0, 8)             # 2 runs, 8 pages total
    struct.pack_into("<QQ", buf, 0x98, 0x10, 4)              # GPA 0x10000..0x14000 -> file 0x2000
    struct.pack_into("<QQ", buf, 0xA8, 0x20, 4)              # GPA 0x20000..0x24000 -> file 0x6000

    # GPA 0x10000 (file 0x2000): PML4 mapping 0xFFFFF80000000000 -> GPA 0x20000
    struct.pack_into("<Q", buf, 0x2000 + 496 * 8, 0x11000 | 0x1)
    struct.pack_into("<Q", buf, 0x3000, 0x12000 | 0x1)
    struct.pack_into("<Q", buf, 0x4000, 0x13000 | 0x1)
    struct.pack_into("<Q", buf, 0x5000, 0x20000 | 0x1)

    # GPA 0x20000 (file 0x6000): payload + KDBG at GPA 0x21000 (file 0x7000)
    msg = b"PAGEDU64_NONZERO_RUN_OK!"
    buf[0x6000 : 0x6000 + len(msg)] = msg
    buf[0x7010:0x7014] = b"KDBG"
    struct.pack_into("<I", buf, 0x7014, 0x340)
    struct.pack_into("<Q", buf, 0x7018, 0xFFFFF80000000000)
    struct.pack_into("<Q", buf, 0x7058, 0x10000)

    out_path = FIXTURES_DIR / "mock_windows_crashdump.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_hypervisor_ept() -> None:
    """Generate mock_hypervisor_ept.bin (128 KB Intel VMCS + execute-only EPT dump)."""
    buf = bytearray(128 * 1024)

    # VMCS header at HPA 0x1000
    struct.pack_into("<II", buf, 0x1000, 1, 0)
    buf[0x1008:0x100C] = b"VMCS"
    eptp = 0x2000 | (3 << 3) | 6
    struct.pack_into("<QQ", buf, 0x1010, eptp, 0x6000)

    # 4-level EPT at HPA 0x2000..0x5000 mapping GPAs 0x6000..0xA000 -> HPAs 0x10000..0x14000
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x7)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x7)
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x7)
    for idx, gpa_page, hpa_page, perm in (
        (0x6, 0x6000, 0x10000, 0x7),
        (0x7, 0x7000, 0x11000, 0x7),
        (0x8, 0x8000, 0x12000, 0x7),
        (0x9, 0x9000, 0x13000, 0x7),
        (0xA, 0xA000, 0x14000, 0x4),  # Execute-only EPT entry!
    ):
        del gpa_page
        struct.pack_into("<Q", buf, 0x5000 + idx * 8, hpa_page | perm)

    # Guest stage-1 PML4 at GPA 0x6000 (HPA 0x10000) mapping GVA 0xFFFF888000001000 -> GPA 0xA000
    struct.pack_into("<Q", buf, 0x10000 + 0x111 * 8, 0x7000 | 0x1)
    struct.pack_into("<Q", buf, 0x11000, 0x8000 | 0x1)
    struct.pack_into("<Q", buf, 0x12000, 0x9000 | 0x1)
    struct.pack_into("<Q", buf, 0x13000 + 1 * 8, 0xA000 | 0x1)

    msg = b"HYPERVISOR_EPT_XO_OK!"
    buf[0x14000 : 0x14000 + len(msg)] = msg

    out_path = FIXTURES_DIR / "mock_hypervisor_ept.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_hypervisor_npt() -> None:
    """Generate mock_hypervisor_npt.bin (128 KB AMD VMCB + NPT two-stage dump)."""
    buf = bytearray(128 * 1024)

    # VMCB header at HPA 0x1000
    buf[0x1000:0x1004] = b"VMCB"
    struct.pack_into("<Q", buf, 0x1090, 1)       # np_enable = 1
    struct.pack_into("<Q", buf, 0x10B0, 0x2000)  # n_cr3
    struct.pack_into("<Q", buf, 0x1558, 0x6000)  # guest_cr3

    # 4-level NPT at HPA 0x2000..0x5000
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x1)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x1)
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x1)
    for idx, hpa_page in (
        (0x6, 0x10000),
        (0x7, 0x11000),
        (0x8, 0x12000),
        (0x9, 0x13000),
        (0xA, 0x14000),
    ):
        struct.pack_into("<Q", buf, 0x5000 + idx * 8, hpa_page | 0x1)

    # Guest stage-1 PML4 at GPA 0x6000 (HPA 0x10000) mapping GVA 0xFFFF888000001000 -> GPA 0xA000
    struct.pack_into("<Q", buf, 0x10000 + 0x111 * 8, 0x7000 | 0x1)
    struct.pack_into("<Q", buf, 0x11000, 0x8000 | 0x1)
    struct.pack_into("<Q", buf, 0x12000, 0x9000 | 0x1)
    struct.pack_into("<Q", buf, 0x13000 + 1 * 8, 0xA000 | 0x1)

    msg = b"HYPERVISOR_NPT_OK!"
    buf[0x14000 : 0x14000 + len(msg)] = msg

    out_path = FIXTURES_DIR / "mock_hypervisor_npt.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_sonicwall_sma() -> None:
    """Generate mock_sonicwall_sma.bin (ELF64 with SonicWall SMA 100 structs, secrets, anomalies)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"SonicWall SMA 100 10.2.1\x00/etc/EasyAccess/\x00NetExtender\x00persist.db\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # SMAS struct at phys 0x2000 (VA 0x601000)
    struct.pack_into("<III", buf, 0x2000, 0x534D4153, 1700004000, 1700004120)
    buf[0x200C:0x2010] = bytes([198, 51, 100, 88])
    buf[0x2010:0x2014] = bytes([10, 200, 0, 10])
    buf[0x2014:0x2018] = b"jdoe"
    buf[0x2028:0x2030] = b"CorpLDAP"
    buf[0x2040:0x204D] = b"SWAP_TOK_0001"
    buf[0x2060:0x206B] = b"NetExtender"
    buf[0x2070:0x2090] = bytes(range(1, 33))
    struct.pack_into("<Q", buf, 0x2090, 0)

    # SMAC struct at phys 0x2200 (VA 0x601200)
    struct.pack_into("<IBB", buf, 0x2200, 0x534D4143, 2, 1)
    buf[0x2208:0x2210] = b"corp-rdp"
    buf[0x2228:0x223E] = b"rdp://10.10.10.50:3389"
    buf[0x2258:0x2263] = b"Engineering"
    struct.pack_into("<Q", buf, 0x2278, 0)

    tail = b"ldap_bind_pw=SmaBindSecret2026!\x00/etc/ld.so.preload\x00/cgi-bin/handleSql\x00OVERSTEP\x00"
    buf[0x2400 : 0x2400 + len(tail)] = tail

    out_path = FIXTURES_DIR / "mock_sonicwall_sma.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_fortinet_fortios() -> None:
    """Generate mock_fortinet_fortios.bin (ELF64 with FortiOS 7.4 structs and secrets)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"FortiOS v7.4.3\x00FortiGate\x00/data/config/sys_global.conf\x00sslvpnd\x00ipsengine\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # FGSS struct at phys 0x2000 (VA 0x601000)
    struct.pack_into("<IIBB", buf, 0x2000, 0x46475353, 1700005000, 1, 6)
    struct.pack_into(">H", buf, 0x200A, 54321)
    buf[0x200C:0x2010] = bytes([203, 0, 113, 40])
    buf[0x2010:0x2014] = bytes([198, 51, 100, 1])
    struct.pack_into(">H", buf, 0x2014, 443)
    buf[0x2018:0x2020] = b"fgt_user"
    buf[0x2030:0x2040] = b"SVPN_COOKIE_7401"
    buf[0x2050:0x2054] = b"root"
    buf[0x2060:0x2080] = bytes(range(10, 42))
    struct.pack_into("<Q", buf, 0x2080, 0)

    # FGPL policy at phys 0x2200 (VA 0x601200) -> next_va 0x601300
    struct.pack_into("<IIBB", buf, 0x2200, 0x4647504C, 10, 1, 1)
    buf[0x220C:0x2218] = b"allow-sslvpn"
    buf[0x2220:0x2228] = b"ssl.root"
    buf[0x2230:0x2235] = b"port1"
    buf[0x2240:0x224B] = b"SSLVPN_ADDR"
    buf[0x2258:0x2260] = b"CORP_NET"
    buf[0x2270:0x2275] = b"HTTPS"
    struct.pack_into("<Q", buf, 0x2278, 0x601300)

    # FGPL admin at phys 0x2300 (VA 0x601300)
    struct.pack_into("<IIBB", buf, 0x2300, 0x4647504C, 1, 1, 2)
    buf[0x230C:0x2314] = b"secadmin"
    buf[0x2320:0x232B] = b"super_admin"
    buf[0x2330:0x233A] = b"10.0.0.0/8"
    buf[0x2340:0x2344] = b"root"
    struct.pack_into("<Q", buf, 0x2378, 0)

    secret_line = b"psksecret FgtPskSecret99\x00"
    buf[0x2500 : 0x2500 + len(secret_line)] = secret_line

    out_path = FIXTURES_DIR / "mock_fortinet_fortios.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_f5_bigip() -> None:
    """Generate mock_f5_bigip.bin (ELF64 with F5 BIG-IP TMOS 17.1 structs and secrets)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"BIG-IP 17.1.1\x00F5 Networks\x00/config/bigip.conf\x00tmm\x00apmd\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # F5TM struct at phys 0x2000 (VA 0x601000)
    struct.pack_into("<IIBB", buf, 0x2000, 0x4635544D, 1700006000, 2, 6)
    struct.pack_into(">H", buf, 0x200A, 44556)
    buf[0x200C:0x2010] = bytes([198, 51, 100, 55])
    buf[0x2010:0x2014] = bytes([192, 0, 2, 10])
    struct.pack_into(">H", buf, 0x2014, 443)
    buf[0x2018:0x2021] = b"apm_alice"
    buf[0x2030:0x203E] = b"/Common/vs_vpn"
    buf[0x2048:0x2055] = b"MRH_SESS_1711"
    buf[0x2068:0x2088] = bytes(range(20, 52))
    struct.pack_into("<Q", buf, 0x2088, 0)

    secret_line = b"radius-secret F5RadSecret77\x00"
    buf[0x2400 : 0x2400 + len(secret_line)] = secret_line

    out_path = FIXTURES_DIR / "mock_f5_bigip.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_juniper_junos() -> None:
    """Generate mock_juniper_junos.bin (ELF64 with Junos 23.2 flowd/rpd structs and secrets)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"JUNOS 23.2R1\x00/config/juniper.conf\x00flowd\x00rpd\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # JNSS flowd_session at phys 0x2000 (VA 0x601000) -> next_va 0x601200
    struct.pack_into("<IIBB", buf, 0x2000, 0x4A4E5353, 1700007000, 1, 6)
    struct.pack_into(">H", buf, 0x200A, 51111)
    buf[0x200C:0x2010] = bytes([10, 10, 1, 5])
    buf[0x2010:0x2014] = bytes([203, 0, 113, 5])
    struct.pack_into(">H", buf, 0x2014, 443)
    buf[0x2018:0x201D] = b"trust"
    buf[0x2028:0x202F] = b"untrust"
    buf[0x2038:0x2047] = b"permit-outbound"
    buf[0x2050:0x2070] = bytes(range(30, 62))
    struct.pack_into("<Q", buf, 0x2080, 0x601200)

    # JNSS rpd_route at phys 0x2200 (VA 0x601200)
    struct.pack_into("<IIBB", buf, 0x2200, 0x4A4E5353, 1700007001, 2, 2)
    struct.pack_into(">H", buf, 0x220A, 0)
    buf[0x220C:0x2210] = bytes([10, 20, 0, 0])
    buf[0x2210:0x2214] = bytes([192, 168, 1, 1])
    struct.pack_into(">H", buf, 0x2214, 16)
    buf[0x2218:0x2222] = b"ge-0/0/0.0"
    buf[0x2228:0x222E] = b"inet.0"
    buf[0x2238:0x2242] = b"bgp-import"
    struct.pack_into("<Q", buf, 0x2280, 0)

    secret_line = b"pre-shared-key JunosIkePsk88\x00"
    buf[0x2400 : 0x2400 + len(secret_line)] = secret_line

    out_path = FIXTURES_DIR / "mock_juniper_junos.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_citrix_netscaler() -> None:
    """Generate mock_citrix_netscaler.bin (ELF64 with Citrix NetScaler 14.1 structs and secrets)."""
    buf = _make_elf64_with_pt_load(512 * 1024, 0x600000, 0x1000, 0x8000)
    banner = b"NetScaler NS14.1\x00Citrix ADC\x00/nsconfig/ns.conf\x00nsppe\x00aaad\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # NSAS struct at phys 0x2000 (VA 0x601000)
    struct.pack_into("<III", buf, 0x2000, 0x4E534153, 1700008000, 1700008050)
    buf[0x200C:0x2010] = bytes([198, 51, 100, 99])
    buf[0x2010:0x2014] = bytes([10, 50, 0, 25])
    buf[0x2014:0x201A] = b"ns_bob"
    buf[0x2028:0x2033] = b"gw_vpn_vsrv"
    buf[0x2040:0x2050] = b"NSC_AAAC_TOK_141"
    buf[0x2060:0x206D] = b"Citrix-Admins"
    buf[0x2070:0x2090] = bytes(range(40, 72))
    struct.pack_into("<Q", buf, 0x2090, 0)

    secret_line = b"ldapBindDnPassword CitrixBindPw55\x00"
    buf[0x2400 : 0x2400 + len(secret_line)] = secret_line

    out_path = FIXTURES_DIR / "mock_citrix_netscaler.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_generic_linux() -> None:
    """Generate mock_generic_linux.bin (128 KB ELF64 ET_CORE EM_X86_64 with PT_NOTE VMCOREINFO)."""
    buf = bytearray(128 * 1024)

    # 64-byte ELF64 LE ET_CORE (e_type=4), EM_X86_64 (e_machine=62), e_phoff=64, e_phnum=1
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    elf_hdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        4,   # e_type = ET_CORE
        62,  # e_machine = EM_X86_64
        1,   # e_version
        0,   # e_entry
        64,  # e_phoff
        0,   # e_shoff
        0,   # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        1,   # e_phnum
        64,  # e_shentsize
        0,   # e_shnum
        0,   # e_shstrndx
    )
    assert len(elf_hdr) == 64
    buf[0:64] = elf_hdr

    # Real VMCOREINFO ELF note at offset 128
    note_name = b"VMCOREINFO\x00"
    note_desc = b"OSRELEASE=6.6.14-generic\nPAGESIZE=4096\n"
    note_name_padded = note_name + b"\x00" * ((4 - len(note_name) % 4) % 4)
    note_desc_padded = note_desc + b"\x00" * ((4 - len(note_desc) % 4) % 4)
    note_hdr = struct.pack("<III", len(note_name), len(note_desc), 0)
    note_data = note_hdr + note_name_padded + note_desc_padded

    # 56-byte PT_NOTE PHDR at offset 64
    phdr = struct.pack(
        "<IIQQQQQQ",
        4,               # p_type = PT_NOTE
        0,               # p_flags
        128,             # p_offset
        0,               # p_vaddr
        0,               # p_paddr
        len(note_data),  # p_filesz
        0,               # p_memsz
        4,               # p_align
    )
    assert len(phdr) == 56
    buf[64:120] = phdr
    buf[128 : 128 + len(note_data)] = note_data

    banner = b"Linux version 6.6.14-generic (gcc 13.2.0)\x00"
    buf[0x400 : 0x400 + len(banner)] = banner

    out_path = FIXTURES_DIR / "mock_generic_linux.bin"
    out_path.write_bytes(bytes(buf))
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(buf)} bytes)")


def generate_linux_lime() -> None:
    """Generate mock_linux_lime.bin (2-range LiME capture with 992 KB PCI hole and VMCOREINFO)."""
    range0_size = 32 * 1024
    range1_size = 32 * 1024
    range0 = bytearray(range0_size)
    range1 = bytearray(range1_size)

    banner = b"Linux version 6.8.12-lime\x00"
    range0[0 : len(banner)] = banner

    vmcore = (
        b"VMCOREINFO\x00"
        b"OSRELEASE=6.8.12-lime\n"
        b"OFFSET(task_struct.pid)=0x560\n"
        b"OFFSET(task_struct.comm)=0x680\n"
        b"OFFSET(task_struct.tasks)=0x4B0\n"
        b"OFFSET(task_struct.real_parent)=0x4C0\n\x00"
    )
    range0[0x200 : 0x200 + len(vmcore)] = vmcore

    # PML4 (0x1000) -> PDPT (0x2000) -> PD (0x3000) -> PT (0x4000)
    # Maps VA 0xFFFF888000100000 -> phys 0x100000 (inside Range 1, across 992 KB hole)
    struct.pack_into("<Q", range0, 0x1000 + 0x111 * 8, 0x2000 | 0x3)
    struct.pack_into("<Q", range0, 0x2000, 0x3000 | 0x3)
    struct.pack_into("<Q", range0, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", range0, 0x4000 + 0x100 * 8, 0x100000 | 0x3)

    msg = b"LIME_PML4_HOLE_OK!"
    range1[0 : len(msg)] = msg

    hdr0 = struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x0, 0x7FFF, b"\x00" * 8)
    hdr1 = struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x100000, 0x107FFF, b"\x00" * 8)
    full_data = hdr0 + bytes(range0) + hdr1 + bytes(range1)

    out_path = FIXTURES_DIR / "mock_linux_lime.bin"
    out_path.write_bytes(full_data)
    os.chmod(out_path, 0o644)
    print(f"Generated {out_path.name} ({len(full_data)} bytes)")


def generate_all() -> None:
    """Generate all mock binary test fixtures."""
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    generate_elf_core()
    generate_raw_dram()
    generate_cisco_ios()
    generate_cisco_iosxe()
    generate_cisco_asa_lina()
    generate_cisco_asa_lina_structs()
    generate_cisco_ftd()
    generate_cisco_nxos()
    generate_paloalto_panos()
    generate_ivanti_pulsesecure()
    generate_linux_swap()
    generate_zram_zswap_dram()
    generate_elf_with_msr_note()
    generate_pml4_raw_dram()
    generate_pml5_dram()
    generate_kpti_dram()
    generate_elf_nt_file()
    generate_elf_core_arm64()
    generate_arm64_dram()
    generate_windows_pagefile()
    generate_windows_x64()
    generate_windows_crashdump()
    generate_hypervisor_ept()
    generate_hypervisor_npt()
    generate_sonicwall_sma()
    generate_fortinet_fortios()
    generate_f5_bigip()
    generate_juniper_junos()
    generate_citrix_netscaler()
    generate_generic_linux()
    generate_linux_lime()


if __name__ == "__main__":
    generate_all()


