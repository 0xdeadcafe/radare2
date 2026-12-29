# Synthetic x64 PE fixture; inspected statically, never executed.
.text
.globl leaf
.globl nonleaf
leaf:
    retq
.p2align 4
.seh_proc nonleaf
nonleaf:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    callq leaf
    addq $40, %rsp
    retq
.seh_endproc
