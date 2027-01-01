from __future__ import annotations

import os
import re
import shlex
import sys

from io import BytesIO
from subprocess import DEVNULL, PIPE, STDOUT, Popen, TimeoutExpired, call
from typing import IO

from refinery.lib.meta import metavars
from refinery.lib.structures import MemoryFile
from refinery.lib.types import Iterable, Param
from refinery.units import Arg, RefineryPartialResult, Unit


def _windows_commandline(arguments: Iterable[str]) -> str:
    """
    Joins the given arguments to a command line for the Windows command interpreter that passes each
    of them to the program unchanged. A double quote is written as two of them, which does not end
    the quoted string for the interpreter: The characters after it cannot start another command. The
    interpreter expands variables even in quoted strings, and one of them expands to a double quote.
    Each percent sign is therefore followed by an expression that expands to nothing, because no
    variable name can then be read across it.
    """
    def quoted(argument: str) -> str:
        argument = re.sub(R'(\\*)("|\Z)', R'\1\1\2\2', argument)
        argument = argument.replace('%', '%%cd:~,%')
        return F'"{argument}"'
    return ' '.join(map(quoted, arguments))


class run(Unit):
    """
    Turns any other shell command into a (frame-compatible) refinery unit.

    Using this unit is only required when you require framing features (variables or multi-chunk
    processing) for running an external program.

    Data is processed by feeding it to the standard input of a process spawned from the given
    command line, and then reading the standard output of that process as the result of the
    operation. The main purpose of this unit is to allow using the syntax from `refinery.lib.frame`
    with other command line tools. By default, the unit streams the output from the executed
    command as individual outputs, but the `buffer` option can be set to buffer all output of a
    single execution. The format string expression `{}` or `{0}` can be used as one of the
    arguments passed to the external command to represent the incoming data. In this case, the data
    will not be sent to the standard input device of the new process.
    """

    _JOIN_TIME = 2
    _WAIT_TIME = 0.01

    def __init__(
        self, *commandline: Param[str, Arg.String(nargs='...', metavar='(all remaining)', help=(
            'All remaining command line tokens form an arbitrary command line to be executed. Use'
            ' format string syntax to insert meta variables and incoming data chunks.'))],
        stream: Param[bool, Arg.Switch('-s',
            help='Stream the command output rather than buffering it.')] = False,
        noinput: Param[bool, Arg.Switch('-x', help='Do not send any input to the new process.')] = False,
        errors: Param[bool, Arg.Switch('-m', help=(
            'Merge stdout and stderr. By default, the standard error stream of the coupled command'
            ' is forwarded to the logger, i.e. it is only visible if -v is also specified.'
        ))] = False,
        timeout: Param[float, Arg.Double('-t', metavar='T', help=(
            'Optionally set an execution timeout as a floating point number in seconds.'
        ))] = 0.0
    ):
        if not commandline:
            raise ValueError('you need to provide a command line.')
        super().__init__(
            commandline=commandline, errors=errors, noinput=noinput, stream=stream, timeout=timeout)

    def _terminate(self, process: Popen[bytes]):
        """
        Stop the given shell process. On Windows, this does not stop the programs that were started
        by the shell, which is why the entire process tree is stopped first. The absolute path makes
        sure that no file from the current directory is executed.
        """
        if os.name == 'nt':
            taskkill = os.path.join(os.environ['SystemRoot'], 'System32', 'taskkill.exe')
            call([taskkill, '/F', '/T', '/PID', str(process.pid)], stdout=DEVNULL, stderr=DEVNULL)
        process.terminate()
        try:
            process.wait(self._JOIN_TIME)
        except TimeoutExpired:
            self.log_warn('process termination may have failed')

    def process(self, data):
        meta = metavars(data)
        used = set()
        commandline = [
            meta.format_str(cmd, self.codec, [data], None, used=used)
            for cmd in self.args.commandline
        ]

        if self.args.noinput:
            self.log_info('sending no input to process stdin')
            data = None

        stream: bool = self.args.stream
        merge: bool = self.args.errors
        timeout: int = self.args.timeout

        if posix := 'posix' in sys.builtin_module_names:
            args = shlex.join(commandline)
        else:
            args = _windows_commandline(commandline)

        self.log_info(args)

        process = Popen(args, shell=True,
            stdin=PIPE, stdout=PIPE, stderr=STDOUT if merge else PIPE, close_fds=posix)

        if not stream and not timeout and not merge:
            out, err = process.communicate(data)
            for line in err.splitlines():
                self.log_info(line)
            yield out
            return

        from queue import Empty, Queue
        from threading import Event, Thread
        from time import monotonic, sleep

        start = monotonic()
        result = bytearray()

        qerr: Queue[bytes] = Queue()
        qout: Queue[bytes] = Queue()
        done = Event()

        def adapter(stream: BytesIO, queue: Queue[bytes], event: Event):
            while not event.is_set():
                out = stream.read1()
                if out:
                    queue.put(out)
                else:
                    break
            stream.close()

        def send(stream: IO[bytes]):
            try:
                with stream:
                    if data:
                        stream.write(data)
            except OSError:
                self.log_info('the process did not read all of its input')

        recvout = Thread(target=adapter, args=(process.stdout, qout, done), daemon=True)
        recvout.start()

        if not merge:
            recverr = Thread(target=adapter, args=(process.stderr, qerr, done), daemon=True)
            recverr.start()
        else:
            recverr = None

        Thread(target=send, args=(process.stdin,), daemon=True).start()

        def queue_read(q: Queue[bytes]):
            try:
                return q.get_nowait()
            except Empty:
                return None

        def finish():
            if recverr is not None:
                recverr.join(self._JOIN_TIME)
            recvout.join(self._JOIN_TIME)
            done.set()

        errbuf = MemoryFile()
        timed_out = False

        while True:
            out = queue_read(qout)
            err = None

            if not merge:
                err = queue_read(qerr)

            if err and self.log_info():
                errbuf.write(err)
                errbuf.seek(0)
                lines = errbuf.readlines()
                errbuf.seek(0)
                errbuf.truncate()
                if lines:
                    if not (done.is_set() or lines[~0].endswith(B'\n')):
                        errbuf.write(lines.pop())
                    for line in lines:
                        if line := line.rstrip(B'\n'):
                            self.log_info(line)
            if out:
                if stream:
                    yield out
                else:
                    result.extend(out)

            if done.is_set():
                if out or err:
                    continue
                if recverr is not None and recverr.is_alive():
                    self.log_warn('stderr receiver thread zombied')
                if recvout.is_alive():
                    self.log_warn('stdout receiver thread zombied')
                break
            elif process.poll() is not None:
                finish()
            elif timeout and monotonic() - start > timeout:
                self.log_info('terminating process after timeout expired')
                self._terminate(process)
                timed_out = True
                finish()
            elif not err and not out:
                sleep(self._WAIT_TIME)

        if timed_out:
            if stream:
                raise RuntimeError('timeout reached, all collected output has been emitted')
            if not result:
                raise RuntimeError('timeout reached, process had no output')
            raise RefineryPartialResult(
                'timeout reached, returning all collected output', partial=result)
        if not stream:
            yield result
