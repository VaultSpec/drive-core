// swift-tools-version:5.9
// The Drive core for the Apple apps: the Rust core (prebuilt, from this repository's releases) and its Swift bindings.
// Add this repository as a package dependency and pin a version. A release sets the URL and checksum below.
// To build against a local scripts/build-apple.sh build instead, set DRIVE_CORE_XCFRAMEWORK to its path (relative to
// this folder), e.g. dist/apple/VaultSpecDriveCoreFFI.xcframework.
import PackageDescription

let ffi: Target = Context.environment["DRIVE_CORE_XCFRAMEWORK"].map {
    .binaryTarget(name: "VaultSpecDriveCoreFFI", path: $0)
} ?? .binaryTarget(
    name: "VaultSpecDriveCoreFFI",
    url: "https://github.com/VaultSpec/drive-core/releases/download/v0.1.0/VaultSpecDriveCoreFFI.xcframework.zip",
    checksum: "31ee0a8f639f7272d72da324c6145da174c6dc6700512b74b6b47e9deffb2997"
)

let package = Package(
    name: "VaultSpecDriveCore",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [.library(name: "VaultSpecDriveCore", targets: ["VaultSpecDriveCore"])],
    targets: [
        ffi,
        .target(
            name: "VaultSpecDriveCore",
            dependencies: ["VaultSpecDriveCoreFFI"],
            path: "ffi/swift/Generated",
            exclude: ["VaultSpecDriveCoreFFI.h", "VaultSpecDriveCoreFFI.modulemap"],
            sources: ["VaultSpecDriveCore.swift"]
        ),
    ]
)
