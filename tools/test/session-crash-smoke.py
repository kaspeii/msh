import os
import pty
import re
import select
import signal
import socket
import sys
import time


class Session:
    def __init__(self, binary, profile, trusted):
        self.pid, self.terminal = pty.fork()
        if self.pid == 0:
            argv = [binary, "connect", "operator@lab"]
            if trusted:
                argv.append("--trust")
            os.execve(binary, argv, {**os.environ, "MSH_SSH_DIR": profile})
        self.pending = b""

    def send(self, line):
        os.write(self.terminal, line.encode() + b"\n")

    def expect(self, marker):
        deadline = time.monotonic() + 8
        while marker not in self.pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.terminal], [], [], remaining)[0]:
                raise AssertionError(f"Missing {marker!r} in {self.pending!r}")
            self.pending += os.read(self.terminal, 4096)
        consumed, self.pending = self.pending.split(marker, 1)
        return consumed

    def kill_client(self):
        os.kill(self.pid, signal.SIGKILL)
        _, status = os.waitpid(self.pid, 0)
        assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
        self.pid = None

    def close(self):
        os.close(self.terminal)
        if self.pid is not None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(self.pid, 0)


def assert_bridge_closed(path):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(2)
        try:
            stream.connect(path)
            stream.sendall(bytes(16))
            assert stream.recv(1) == b"", "Clipboard bridge authenticated after its client died"
        except (FileNotFoundError, ConnectionRefusedError, BrokenPipeError, ConnectionResetError):
            pass


def main(binary, first_profile, second_profile):
    trusted = Session(binary, first_profile, True)
    try:
        ordinary = Session(binary, second_profile, False)
        try:
            trusted.send(r"printf 'msh-overlap' | msh-copy && printf '\nCOPY_OK\n'")
            trusted.expect(b"\r\nCOPY_OK\r\n")
            ordinary.send(r"""msh-paste >/dev/null; printf '\nPASTE_%s\n' "$?" """)
            ordinary.expect(b"\r\nPASTE_1\r\n")
            ordinary.send(r"""printf '\nFIXTURE_SOCKET:%s-%s\n' "$MSH_REMOTE_CLIENT" "$MSH_REMOTE_SESSION" """)
            ordinary.expect(b"\r\nFIXTURE_SOCKET:")
            endpoint = ordinary.expect(b"\r\n").decode("ascii")
            assert re.fullmatch(r"[a-f0-9]{32}-[a-f0-9]{32}", endpoint), repr(endpoint)
            remote_socket = f"/tmp/msh-{endpoint}.sock"
            assert os.path.exists(remote_socket)
            ordinary.kill_client()
            assert_bridge_closed(remote_socket)
            trusted.send(r"""printf '\nTRUSTED_%s\n' "$(msh-paste)" """)
            trusted.expect(b"\r\nTRUSTED_msh-overlap\r\n")
            trusted.send("exit 0")
            trusted.expect(b"closed.")
            _, status = os.waitpid(trusted.pid, 0)
            trusted.pid = None
            assert os.waitstatus_to_exitcode(status) == 0
        finally:
            ordinary.close()
    finally:
        trusted.close()
    print("Independent trusted and ordinary sessions kept their permissions after client crash")


if __name__ == "__main__":
    main(*sys.argv[1:])
