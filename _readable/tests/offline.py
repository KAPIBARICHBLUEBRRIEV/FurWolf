"""Linux smoke test. Run with python3 tests/offline.py ./furwolf."""

import ctypes as c
import hashlib
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


# RU: Фильтр действует только в дочернем процессе и наследуется при запуске FurWolf.
# EN: The filter applies only to the child and survives exec of FurWolf.
def restrict_network():
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = c.c_void_p
    allow, kill_process = 0x7FFF0000, 0x80000000
    ctx = c.c_void_p(lib.seccomp_init(allow))
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    for name in (b"socket", b"socketpair", b"connect", b"bind", b"listen",
                 b"accept", b"accept4", b"sendto", b"sendmsg", b"sendmmsg"):
        number = lib.seccomp_syscall_resolve_name(name)
        if number < 0 or lib.seccomp_rule_add(ctx, c.c_uint(kill_process), number, 0):
            raise RuntimeError(name)
    if lib.seccomp_load(ctx):
        raise RuntimeError("seccomp_load failed")
    lib.seccomp_release(ctx)


# RU: Контрольный процесс обязан завершиться от SIGSYS до проверки команд.
# EN: The control process must receive SIGSYS before we check the CLI.
def check(binary):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "bad.toml").write_text("mode='local'\nquota_mib=8\nnetwork=true")
        sample = b"FurWolf"
        (root / "sample").write_bytes(sample)
        digest = hashlib.sha256(sample).hexdigest()
        cases = [
            ([sys.executable, "-I", "-c", "import socket; socket.socket()"], -signal.SIGSYS),
            ([binary, "version"], 0),
            ([binary, "doctor"], 0),
            ([binary, "profile"], 0),
            ([binary, "profile", "bad.toml"], 1),
            ([binary, "put", "sample"], 0),
            ([binary, "reconcile"], 0),
            ([binary, "verify", digest], 0),
            ([binary, "get", digest], 0),
            ([binary], 2),
        ]
        for command, expected in cases:
            result = subprocess.run(command, cwd=root, preexec_fn=restrict_network,
                                    capture_output=True, timeout=10)
            if result.returncode != expected:
                raise RuntimeError((command, result.returncode, result.stderr))
            if command[1:2] == ["get"] and result.stdout != sample:
                raise RuntimeError("stored bytes differ")
            print(command, result.returncode)


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
