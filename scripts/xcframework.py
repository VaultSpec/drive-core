#!/usr/bin/env python3
"""Lays out an XCFramework of static libraries, as `xcodebuild -create-xcframework` does, for building on Linux where
x86Sim's xcodebuild needs an llvm-lipo that reads the newest Rust's objects. Usage:
  xcframework.py OUT.xcframework HEADERS_DIR LIB:PLATFORM[:VARIANT]:ARCH[,ARCH] ...
e.g. ios:arm64, ios:simulator:arm64,x86_64, macos:arm64,x86_64."""
import plistlib
import shutil
import sys
from pathlib import Path

out, headers, specs = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:]
shutil.rmtree(out, ignore_errors=True)
out.mkdir(parents=True)
libraries = []
for spec in specs:
    lib, platform, *rest = spec.split(":")
    variant = rest[0] if len(rest) == 2 else None
    archs = sorted(rest[-1].split(","))
    ident = f"{platform}-{'_'.join(archs)}" + (f"-{variant}" if variant else "")
    folder = out / ident
    folder.mkdir()
    shutil.copy2(lib, folder / Path(lib).name)
    shutil.copytree(headers, folder / "Headers")
    entry = {
        "BinaryPath": Path(lib).name,
        "HeadersPath": "Headers",
        "LibraryIdentifier": ident,
        "LibraryPath": Path(lib).name,
        "SupportedArchitectures": archs,
        "SupportedPlatform": platform,
    }
    if variant:
        entry["SupportedPlatformVariant"] = variant
    libraries.append(entry)
with open(out / "Info.plist", "wb") as f:
    plistlib.dump({"AvailableLibraries": libraries, "CFBundlePackageType": "XFWK", "XCFrameworkFormatVersion": "1.0"}, f, sort_keys=True)
