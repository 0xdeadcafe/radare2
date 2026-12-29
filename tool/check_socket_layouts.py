"""Compiler and Radare2 socket layout checks, called by check_live_posix_profiles.py."""

import json
import subprocess


def check_sockets(root, image, profile, abi, includes, r2, exports):
    lp64 = abi != 'musl_o32'
    native = abi == 'glibc_lp64'
    ptr = 8 if lp64 else 4
    compiler = ['clang']
    if includes:
        target = 'aarch64-linux-musl' if lp64 else 'mips-linux-musl'
        compiler += ['--target='+target, '-nostdinc', '-isystem', str(includes)]
    compiler += ['-Werror', '-fsyntax-only', '-x', 'c', '-']
    system = b'#include <stddef.h>\n#include <sys/socket.h>\n#include <sys/uio.h>\n#include <netdb.h>\n#include <netinet/in.h>\n#include <sys/un.h>\n'
    overlay = {'glibc_lp64':'libc/socket-glibc-lp64.h','musl_arm64':'musl/socket-arm64.h',
               'musl_o32':'musl/socket-o32.h'}[abi]
    corpus = ('#include <stddef.h>\n'+(root/'types/libc/socket-layout.h').read_text()
              +(root/'types'/overlay).read_text()).encode()
    suffix = 'lp64' if lp64 else 'o32'
    cases = (
        ('msghdr', 'msghdr_'+abi, 56 if lp64 else 28,
         'msg_name msg_namelen msg_iov msg_iovlen msg_control msg_controllen msg_flags',
         [0,8,16,24,32,40,48] if lp64 else list(range(0,28,4))),
        ('cmsghdr','cmsghdr_'+abi, 16 if lp64 else 12, 'cmsg_len cmsg_level cmsg_type',
         [0,8,12] if lp64 else [0,4,8]),
        ('iovec','iovec_'+suffix,2*ptr,'iov_base iov_len',[0,ptr]),
        ('addrinfo','addrinfo_'+suffix,48 if lp64 else 32,
         'ai_flags ai_family ai_socktype ai_protocol ai_addrlen ai_addr ai_canonname ai_next',
         [0,4,8,12,16,24,32,40] if lp64 else list(range(0,32,4))),
        ('sockaddr','sockaddr_linux',16,'sa_family sa_data',[0,2]),
        ('sockaddr_in','sockaddr_in_linux',16,'sin_family sin_port sin_addr sin_zero',[0,2,4,8]),
        ('sockaddr_in6','sockaddr_in6_linux',28,'sin6_family sin6_port sin6_flowinfo sin6_addr sin6_scope_id',[0,2,4,8,24]),
        ('sockaddr_un','sockaddr_un_linux',110,'sun_family sun_path',[0,2]),
    )
    lengths = [('msghdr','msg_iovlen','size_t' if native else 'int'),
               ('msghdr','msg_controllen','size_t' if native else 'unsigned int'),
               ('cmsghdr','cmsg_len','size_t' if native else 'unsigned int'),
               ('msghdr','msg_namelen','unsigned int'), ('addrinfo','ai_addrlen','unsigned int'),
               ('iovec','iov_len','size_t'), ('sockaddr','sa_family','unsigned short')]

    def field_type(struct, member, kind):
        return f'_Static_assert(__builtin_types_compatible_p(__typeof__(((struct {struct} *)0)->{member}),{kind}),"{member} type");\n'.encode()

    abi_checks = b''.join(field_type(*entry) for entry in lengths)
    for struct, _, size, members, offsets in cases:
        abi_checks += f'_Static_assert(sizeof(struct {struct})=={size},"{struct} size");\n'.encode()
        for member, offset in zip(members.split(),offsets,strict=True):
            abi_checks += f'_Static_assert(__builtin_offsetof(struct {struct},{member})=={offset},"{member} offset");\n'.encode()
    for source in (system,corpus):
        subprocess.run(compiler,input=source+abi_checks,check=True,timeout=15)
    wrong = field_type('msghdr','msg_iovlen','int' if native else 'size_t')
    control = subprocess.run(compiler,input=system+wrong,capture_output=True,timeout=15)
    assert control.returncode and b'msg_iovlen type' in control.stderr

    output = r2(image,f'. {root}/profiles/{profile};. {root}/format/linux-socket.pf;tsj;'+
                ';'.join(f'pfs.{fmt};pfj.{fmt} @ 0 @e:io.va=false' for _,fmt,_,_,_ in cases)).splitlines()
    types = {row['name']:row for row in json.loads(output[0])}
    for struct,member,_ in lengths:
        expected = {'msg_iovlen': ptr if native else 4, 'msg_controllen': ptr if native else 4,
                    'cmsg_len': ptr if native else 4, 'iov_len':ptr, 'sa_family':2}.get(member,4)
        assert next(f['size'] for f in types[struct]['fields'] if f['name']==member)==expected
    for i,(_,fmt,size,_,offsets) in enumerate(cases):
        assert int(output[2*i+1]) == size, fmt
        assert [field['offset'] for field in json.loads(output[2*i+2])] == offsets,fmt
    names = {'sendmsg','recvmsg','getaddrinfo','freeaddrinfo'}
    oracle = exports(image,names)
    assert set(oracle)==names
    observed = {(row['name'],row['vaddr']) for row in json.loads(r2(image,'isj'))}
    assert set(oracle.items()) <= observed
    return dict(layouts=len(cases),wrong_width_rejected=True,exports=oracle)
