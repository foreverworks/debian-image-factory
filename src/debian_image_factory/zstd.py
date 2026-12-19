"""Reading zstd on the machine that runs the checks: an installer's two stages (DESIGN 8.1) are compressed with it.

Python has had zstd in its standard library since 3.14, and the factory supports 3.13, so both functions run the
`zstd` command. Nothing else needs it: a machine without it still tests every other artifact.
"""

import contextlib
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Final, cast

COMMAND: Final = ("zstd", "-q", "-d", "-c")
MISSING: Final = "the zstd command is needed to read an installer built in two stages, and none is on PATH"


class ZstdError(OSError):
    """The bytes are not whole zstd data, or there is no zstd command here."""


@contextlib.contextmanager
def running(source: IO[bytes]) -> Iterator[subprocess.Popen[bytes]]:
    """`zstd -d` reading the file `source` from its start; stopped on the way out when it still runs."""
    try:
        process = subprocess.Popen(COMMAND, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise ZstdError(MISSING) from None
    with process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()


def said(process: subprocess.Popen[bytes]) -> str:
    assert process.stderr is not None
    return process.stderr.read().decode("utf-8", "replace").strip() or f"exit {process.returncode}"


def decompress(data: bytes, limit: int) -> bytes:
    """The content of `data`, at most `limit` bytes; more, or data that does not decode, is an error."""
    with tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        with running(source) as process:
            assert process.stdout is not None
            out = process.stdout.read(limit + 1)
            if len(out) > limit:
                raise ZstdError(f"more than {limit} bytes")
            if process.wait() != 0:
                raise ZstdError(said(process))
    return out


@contextlib.contextmanager
def reading(path: Path) -> Iterator[IO[bytes]]:
    """The content of the zstd file `path`, as a stream. A file that does not decode to its end is an error once
    the reader has reached the end of the stream; one that stops before it is told nothing."""
    with path.open("rb") as source, running(source) as process:
        stream = cast(IO[bytes], process.stdout)
        yield stream
        if not stream.read(1) and process.wait() != 0:
            raise ZstdError(f"{path.name}: {said(process)}")
