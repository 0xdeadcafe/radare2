# rustc 1.95.0 x86-64 standard library
#
# Optional sysroot pack recorded for Rust 1.95.0 x86_64-unknown-linux-gnu
# (commit 59807616e1fa2540724bfbac14d7976d7e4a3860). Verify the artifact and
# toolchain before selecting it; pack load success is not match evidence.
#
# Covers prebuilt std/core/alloc and the std-bundled crates. It does not
# cover generic monomorphizations compiled into the user crate.
#
# Names are rust v0 mangled. Demangle a hit:
#   echo '_RNvNtCsjrHSEGnQ3l9_3std3env4__var' | llvm-cxxfilt-14
#
# Review candidates without renaming: af @ <va>; afij @ <va>; zb 3 @ <va>
# Verify the inferred function start first. zb can rank a neighboring function
# at 1.0 if previous analysis covers the requested VA. Retry in a clean session.
# See docs/rust-rank-variants.md; a score alone is not proof of identity.

e asm.arch=x86
e asm.bits=64
e cfg.bigendian=false
e zign.graph=false
e zign.mincc=1
e zign.minsz=8

zo rust/amd64/rustc-1.95.0.zsig
