# ARM64 & Hypervisor Two-Stage Analysis

VantaCore Engine supports AArch64 (`arm64`) memory dumps as well as nested guest VMs inside Intel VT-x (`EPT`) and AMD-V (`NPT`) hypervisor captures.

## ARM64 Translation (`ARM64TranslationBackend`)

`ARM64TranslationBackend` (`arm64`) detects both ELF64 `EM_AARCH64` (`e_machine == 183`) core dumps and raw ARM64 physical DRAM dumps containing Flattened Device Tree (`DTB`) headers, Linux ARM64 `Image` headers (`ARM\x64`), or 2 KB-aligned exception vector tables.

Key translation capabilities:

- **TTBR0 / TTBR1 Bit-55 Split**: Virtual addresses with bit 55 set (`>= 0xFFFF000000000000`) or `GLOBAL_KERNEL` reads route to `TTBR1` (`swapper_pg_dir`), while user-space addresses route to ASID-masked `TTBR0`.
- **TBI Top-Byte Ignore Stripping**: Tag bytes `[63:56]` (e.g., `0xB4...`) are stripped via bit-55 sign extension before canonical range verification and page walking.
- **Granules & `VA_BITS`**: Supports `4 KB`, `16 KB`, and `64 KB` translation granules across `VA_BITS` in `{39, 42, 48, 52}`, including valid L1/L2 block descriptors and strict rejection of reserved L3 `0b01` descriptors.
- **ARM64 KASLR & KPTI**: Parses ELF `VMCOREINFO` `KERNELOFFSET=` slides and detects dual-PGD `tramp_pg_dir` / `swapper_pg_dir` KPTI layouts.

## Hypervisor EPT / NPT Two-Stage Translation

`HypervisorTranslationBackend` detects Intel `VMCS` (`EPTP`) and AMD `VMCB` (`n_cr3` with `np_enable=1`) structures and performs two-stage `GVA -> GPA -> HPA` translation:

- **Intel EPT (`hypervisor_ept_*`)**: Treats `(entry & 0x7) != 0` as present (supporting execute-only EPT pages) and resolves 1 GB PDPT and 2 MB PD large pages.
- **AMD NPT (`hypervisor_npt_*`)**: Walks 4-level NPT tables with `(entry & 0x1) != 0` present checks and 1 GB / 2 MB large page support.
- **Safe Fallback**: If stage-2 root structures are corrupted or unresolvable, VantaCore emits a `WARNING` and falls back to host-physical interpretation (`hypervisor_fallback_*`).

## Example CLI Usage

```bash
vantacore detect /evidence/arm64_core.elf --json
vantacore scan /evidence/kvm_guest_ept.raw --json
```
