# TE Scope

TE Scope is a Windows 11 desktop app for PC health, live telemetry, and diagnostics. It includes a dashboard and a customizable telemetry pop-out.

## Features

- Live CPU, GPU, memory, disk, and network readings, with per-thread CPU history and preferred-core indicators where Windows reports them.
- Read-only Windows health checks, drive health, device warnings, and an on-demand driver update check.
- Network activity and Windows Firewall rule inspection by application.
- Bugcheck and incident analysis, a searchable system profile, and local diagnostic exports.
- Disk usage and preview-based cleanup, plus Startup & Sign-in inspection.

## Build on Windows

Use Windows 11 x64, stable Rust with the MSVC toolchain, the Visual Studio C++ Build Tools, and a Windows SDK.

```powershell
cargo build --locked --release --workspace
cargo run --locked -p te-optimizer
```

Run the workspace checks before proposing a change.

```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

The dashboard and telemetry pop-out share an on-demand sampler. The separate Windows worker runs fixed maintenance operations. Scheduled health checks are read-only. Interactive changes use their own previews or confirmation.
