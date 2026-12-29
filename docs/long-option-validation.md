# Long-option table validation

`tool/check_getopt_long_options.py` compares the `getopt_long` option table
addressed by the LEA to `%rcx` at one main callsite in `/usr/bin/ls` and
`/usr/bin/rm` with the corresponding GNU coreutils 9.6 `long_options` /
`long_opts` declaration. The table lives in `.data.rel.ro`; each 32-byte
`struct option` record contains the file-relative name pointer, argument
kind, flag/value and index. The checker bounds the record and string reads,
counts the source's `GETOPT_{HELP,VERSION}_OPTION_DECL` macros, and checks
the names and order.

Evidence: `/usr/bin/ls` 0x270a0, 44 records; `/usr/bin/rm` 0x12980, 11
records. These are static table coordinates, not runtime option parsing or
calling-convention proof. Both binaries' SHA-256 hashes and the coreutils
9.6 tarball (GNU-key verified with `gpgv`) pin the inputs. The checker is
opt-in, reads no network, and uses a network-disabled Bubblewrap view.

Command (with the extracted source mounted at `/source`):

    bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
      --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev \
      --proc /proc --tmpfs /tmp \
      --ro-bind /tmp/r2corpus-fresh/coreutils-9.6/src /source \
      --ro-bind "$PWD/tool/check_getopt_long_options.py" /check.py \
      --chdir /tmp python3 /check.py

Pins: `/usr/bin/ls` SHA-256 `8dbd8e6147992dfde2d00c68583c0b1b9073f91aff1e080bea74f742eb18279b`;
`/usr/bin/rm` SHA-256 `a5b7ff8da17e0b79e161d8fc912c92ad1b38dc6181e2b5d7c787f9590a78da65`;
coreutils-9.6 tarball SHA-256 `7a0124327b398fd9eb1a6abde583389821422c744ffa10734b24f557610d3283`.
