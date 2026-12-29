"""The single wrapper around the ``openssl`` command, and the base error type."""

from __future__ import annotations

import os
import subprocess


class CAError(Exception):
    """Raised when an openssl command fails or the CA is in an invalid state."""


def run_openssl(
    args: list[str], input: bytes | None = None, secret: str | None = None
) -> bytes:
    """Run openssl with *args*, return stdout bytes, raise CAError on failure.

    *secret* is handed over on an inherited pipe as ``-pass fd:N``, because other
    users can read command lines.
    """
    cmd = ["openssl"] + args
    if secret is None:
        result = subprocess.run(cmd, input=input, capture_output=True)
    else:
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(write_fd, "wb") as f:
                f.write(secret.encode() + b"\n")
            result = subprocess.run(
                [*cmd, "-pass", f"fd:{read_fd}"],
                input=input,
                capture_output=True,
                pass_fds=(read_fd,),
            )
        finally:
            os.close(read_fd)
    if result.returncode != 0:
        raise CAError(result.stderr.decode(errors="replace").strip())
    return result.stdout
