# Test Fixtures

This directory contains mock binary files used to test VantaCore Engine:

- `mock_elf_core_x86_64.bin`: A mock ELF64 core dump header (ET_CORE, EM_X86_64).
- `mock_raw_dram.bin`: A 16MB raw flat binary DRAM image containing synthetic pointers.
- `mock_cisco_ios.bin`: A 1MB flat binary memory image containing embedded Cisco IOS banners.
- `mock_cisco_asa_lina.bin`: A mock ELF64 core dump of Cisco ASA's `lina` process, including a PT_NOTE header, NT_PRPSINFO notes, and Cisco ASA version strings.
- `mock_sonicwall_sma.bin`: A mock ELF64 dump for SonicWall SMA 100 (`SMAS` session struct, `SMAC` config struct, `ldap_bind_pw=`, and persistence/OVERSTEP tampering indicators).
- `mock_fortinet_fortios.bin`: A mock ELF64 dump for Fortinet FortiOS 7.4 (`FGSS` session struct, `FGPL` policy/admin structs, `SVPNCOOKIE`, and `psksecret`).
- `mock_f5_bigip.bin`: A mock ELF64 dump for F5 BIG-IP TMOS 17.1 (`F5TM` TMM/APM session struct, `MRHSession`, and `radius-secret`).
- `mock_juniper_junos.bin`: A mock ELF64 dump for FreeBSD-derived Juniper Junos OS 23.2 (`JNSS` `flowd` session and `rpd` route structs, and `pre-shared-key`).
- `mock_citrix_netscaler.bin`: A mock ELF64 dump for FreeBSD-derived Citrix NetScaler 14.1 (`NSAS` AAA session struct, `NSC_AAAC`, and `ldapBindDnPassword`).
- `mock_generic_linux.bin`: A 128 KB ELF64 `ET_CORE` (`EM_X86_64`) dump with a `PT_NOTE` `VMCOREINFO` (`OSRELEASE=6.6.14-generic`) and Linux kernel banner without appliance-specific signatures.
- `mock_linux_lime.bin`: A 2-range LiME/AVML (`EMiL`, v1) Linux capture with a 992 KB physical RAM hole, `VMCOREINFO` custom `task_struct` offsets, and PML4 page tables translating across the hole.

## Regeneration

These fixtures are deterministically generated and should not be modified manually. To regenerate them, run:

```bash
pixi run generate-fixtures
```

Or run the script directly:

```bash
python tests/fixtures/generate_fixtures.py
```
