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


if __name__ == "__main__":
    generate_all()


