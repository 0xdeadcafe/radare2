# rustc 1.95.0 x86-64 standard library
#
# Sysroot zignatures for binaries built with rustup toolchain 1.95.0
# (commit 59807616e1fa2540724bfbac14d7976d7e4a3860), including hl-node.
#
# Covers prebuilt std/core/alloc and the std-bundled crates. It does not
# cover generic monomorphizations compiled into the user crate.
#
# Names are rust v0 mangled. Demangle a hit:
#   echo '_RNvNtCsjrHSEGnQ3l9_3std3env4__var' | llvm-cxxfilt-14
#
# z/ ignores relocation masks in r2 6.1.9 and reports nothing. Match with
# zb from inside an analyzed function (score 1.0 is exact):
#   s <addr>; af; zb 1

e asm.arch=x86
e asm.bits=64
e zign.graph=false
e zign.mincc=1
e zign.minsz=8

zo rust/amd64/rustc-1.95.0.zsig
