# Kernel Same-Page Merging (KSM) & Shared Memory

Modern Linux, hypervisor, and Windows memory images extensively share physical pages across multiple virtual address spaces using **Kernel Same-page Merging (KSM)**, Copy-on-Write (`CoW`) fork pages, and shared dynamic libraries (`libc.so`, `kernel32.dll`).

## Why Physical Addresses Cannot Be Graph Node Keys

If a forensic graph keyed memory nodes by **physical address**, two unrelated processes mapping the same CoW zero page, KSM-deduplicated page, or shared DLL page would collapse into a single node—creating false forensic edges between independent processes.

## VantaCore's Bifurcated Namespacing

VantaCore Engine enforces strict virtual-address namespacing in every `TranslationBackend` and extractor:

- **User-Space Nodes**: Keyed by `(namespace_id, virtual_address)`, where `namespace_id` is the process's masked page-table base (`CR3 & 0xFFFFFFFFFFFFF000`, Windows `DirectoryTableBase`, or ARM64 `TTBR0 & ~mask`). Two processes sharing a physical frame at the same or different virtual addresses remain distinct forensic nodes.
- **Kernel-Space Nodes**: Keyed by `("GLOBAL_KERNEL", virtual_address)` using the kernel PGD (`swapper_pg_dir`, KPTI kernel CR3, Windows `System` DTB, or ARM64 `TTBR1`). Kernel structures are shared once globally rather than duplicated per process.
- **Flat Physical Mode**: Non-MMU firmware images (such as Cisco IOS Classic) use `("FLAT_PHYSICAL", physical_address)` exclusively.

## Hypervisor Stage-2 Deduplication

Under Intel EPT and AMD NPT, multiple guest virtual pages can also map to shared host physical pages via KSM on the hypervisor host. `HypervisorTranslationBackend` preserves guest `(CR3, GVA)` isolation above `_GuestPhysicalMemoryView` while translating `GPA -> HPA` purely for read-only I/O.
