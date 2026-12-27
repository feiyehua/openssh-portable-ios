"""Inspect the extracted Mach-O files without running iOS code on the host."""
from pathlib import Path
import struct
import subprocess
import sys

base, prefix, minimum, kind = sys.argv[1:]
base = Path(base)
lib = 'usr/lib/feiyehua/'
crypto = prefix + '/' + lib + 'libcrypto.3.dylib'
files = [lib + 'libcrypto.3.dylib', lib + 'libssl.3.dylib']
if kind == 'ssh':
    files = ['usr/bin/' + x for x in 'ssh scp sftp ssh-keygen ssh-keyscan ssh-add ssh-agent'.split()]
    files += ['usr/sbin/sshd']
    files += ['usr/libexec/' + x for x in
              'sshd-auth sshd-session sftp-server ssh-keysign ssh-sk-helper ssh-pkcs11-helper'.split()]
    config = (base / 'etc/ssh/sshd_config').read_text()
    assert ['Subsystem', 'sftp', prefix + '/usr/libexec/sftp-server'] in [
        line.split() for line in config.splitlines()]
    assert (base / 'etc/ssh/ssh_config').is_file()
    assert not list((base / 'etc/ssh').glob('ssh_host_*'))
    assert (base / 'var/empty').is_dir()

for rel in files:
    path = base / rel
    data = path.read_bytes()
    assert struct.unpack_from('<II', data) == (0xfeedfacf, 0x100000c), path
    offset, version, deps = 32, None, []
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size, arg = struct.unpack_from('<III', data, offset)
        if cmd == 0x25:  # LC_VERSION_MIN_IPHONEOS
            version = arg
        elif cmd == 0x32:  # LC_BUILD_VERSION
            assert arg == 2, path
            version = struct.unpack_from('<I', data, offset + 12)[0]
        elif cmd == 0x80000034:
            assert minimum != '10.0', path
        elif cmd in (12, 13, 0x80000018):
            name = data[offset + arg:offset + size].split(b'\0')[0].decode()
            if cmd == 13:
                assert name == prefix + '/' + rel, name
            else:
                deps.append(name)
                assert name == crypto or name.startswith(('/usr/lib/libSystem.', '/usr/lib/libz.',
                                                          '/usr/lib/libresolv.')), name
        offset += size
    assert version == int(float(minimum)) << 16, (path, version)
    if path.name in ('ssh', 'sshd', 'sshd-auth', 'sshd-session', 'libssl.3.dylib'):
        assert crypto in deps, (path, deps)
    sig = subprocess.check_output(['ldid', '-h', path], stderr=subprocess.STDOUT)
    assert b'CDHash=' in sig, path
    print('Checked', path.name, minimum, *deps)
