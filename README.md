# mho-decomp

[![Discord](https://img.shields.io/badge/Discord-Monster%20Hunter%20Decompilers-5865F2?logo=discord&logoColor=white)](https://discord.gg/Qe9FjRCTgR)
[![ByteMatch](https://img.shields.io/badge/ByteMatch-Progress-10b981)](https://bytematch.dev/LESISTIUS-MH/mho-decomp)

An open-source, clean-room **matching C++ decompilation** project targeting **`CryGame.dll`** from **Monster Hunter Online** (PC x86, Tencent CryEngine 3, MSVC 2013).

> **Legal / Clean-Room Policy:** This repository contains **zero** copyrighted Tencent/Capcom assets, `.exe`/`.dll` binaries, or archives. Contributors must supply their own local `CryGame.dll`.

## Target Binary (Verified)

> **Why `CryGame.dll` (and not `MHOClient.exe`)?**
> `MHOClient.exe` is packed/virtualized by Tencent TenProtect 3 (`.tp3`/`.tvm0`, entropy `7.92`), whereas `CryGame.dll`'s **`30.1 MiB` `.text` section is unpacked** (entropy `6.49`, standard x86 MSVC 2013 machine code).

| Field | Value |
|---|---|
| **Target Module** | `Bin/Client/Bin32/CryGame.dll` (32-bit x86 PE) |
| **Compiler / Linker** | MSVC 2013 (`Linker 12.0`, Rich Header present) |
| **Size** | `35,210,504` bytes (`33.58 MiB`) |
| **SHA-256** | `fa19e21e5b679fafcde3d14857b2c91c0b9fdee87b39d36761ac368b7cfecdd7` |
| **Image Base** | `0x10000000` (Entry RVA `0x01A89C54`) |
| **`.text`** | RVA `0x00001000`, Raw `0x00000400`, Size `0x01CB7600` (`30,111,232 B`) |
| **`.rdata`** | RVA `0x01CB9000`, Raw `0x01CB7A00`, Size `0x0013D400` (`1,299,456 B`) |
| **`.data`** | RVA `0x01DF7000`, Raw `0x01DF4E00`, Size `0x00229000` (`2,265,088 B`) |

## Quick Start

1. Place your `CryGame.dll` at `orig/mho_final/CryGame.dll`.
2. Split into x86 COFF `.obj` targets and generate `objdiff.json`:
   ```bash
   python tools/split_pe.py --pe orig/mho_final/CryGame.dll
   ```
3. Compile matched `.cpp` units with **MSVC 2013 (v120, x86)** into `build/mho_final/src/*.obj`, inspect diffs in [`objdiff`](https://github.com/encounter/objdiff), and generate `build/mho_final/report.json` for [`bytematch.dev`](https://bytematch.dev).
