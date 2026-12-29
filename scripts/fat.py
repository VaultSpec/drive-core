#!/usr/bin/env python3
"""Joins thin Mach-O files or static libraries (one arm64, one x86_64) into one universal file, as `lipo -create`
does, for building on Linux where lipo is missing or older than Rust's LLVM. Usage: fat.py OUT ARM64_FILE X86_64_FILE"""
import struct
import sys

out, arm64, x86_64 = sys.argv[1:4]
# cputype, cpusubtype (mach/machine.h): CPU_TYPE_ARM64 / ALL, CPU_TYPE_X86_64 / ALL
slices = [(0x0100000C, 0, open(arm64, "rb").read()), (0x01000007, 3, open(x86_64, "rb").read())]
align = 14  # 16 KB, as lipo aligns arm64 slices
offset = 1 << align
header = struct.pack(">II", 0xCAFEBABE, len(slices))
body = b""
for cputype, subtype, data in slices:
    header += struct.pack(">iiIII", cputype, subtype, offset + len(body), len(data), align)
    body += data
    body += b"\0" * (-len(body) % (1 << align))
with open(out, "wb") as f:
    f.write(header.ljust(offset, b"\0") + body)
