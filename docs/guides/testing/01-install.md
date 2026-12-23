# 1. Install

Verified on Linux (x86-64) with Rust 1.98.1. Other systems are untested; reports are welcome.

You need Git, a C/C++ toolchain, Rust 1.89 or newer ([rustup.rs](https://rustup.rs)) and `protoc`
(Debian/Ubuntu: `sudo apt install build-essential protobuf-compiler git`). Keep about 10 GB of disk free.

```bash
git clone https://github.com/RebornBeat/AEVOR.git
cd AEVOR
cargo build -p node -p aevor-cli -j 2      # -j 2 suits an 8 GB machine
```

You now have `target/debug/aevor-node` (the node) and `target/debug/aevor` (the command-line tool). The
commands in these guides are run from the repository folder. `cargo clean` frees the disk space afterwards.

Updating to newer code: `git pull`, build again, and delete your node's data folder before restarting.

## What does your machine have?

```bash
target/debug/aevor tee detect     # which TEE the node would use
```

`none (simulation)` is fine for testing. A GPU is not used by this version; nothing to set up.
