#!/usr/bin/env python3
"""Fast native prompt intake; other lifecycle work is loaded only when needed."""

# Leave time for Python startup, process scheduling and Codex to read the
# response within its three-second command hook timeout.
CODEX_REPLY_SECONDS = 1.5
CODEX_WORK_SECONDS = 15


def __getattr__(name):
    # Keep the established import API without eagerly importing SQLite/HTTP helpers.
    if name in ('Dispatcher', 'invocation_context'):
        from babel import lifecycle_dispatcher
        return getattr(lifecycle_dispatcher, name)
    raise AttributeError(name)


def codex_hook(raw, data, deadline):
    """Keep slow mailbox I/O out of the native command's critical path.

    This is the single-threaded Linux hook entrypoint. Fork before opening any
    database or taking any lock. The original handler runs exactly once and
    can finish publishing the native evidence if the foreground wait expires.
    """
    import io
    import json
    import os
    import signal
    import socket
    import sys
    import time

    # The hook's own PID is short-lived and must never become a resume ID.
    invocation = None
    if data.get('hook_event_name') == 'SessionStart' and data.get('source') == 'resume':
        from babel.core import BridgeError
        from babel.lifecycle_dispatcher import invocation_context
        try:
            invocation = invocation_context()
        except BridgeError:
            raise ValueError('Native runtime unavailable') from None

    reader, writer = socket.socketpair(type=socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        try:
            reader.close()
            os.setsid()
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.alarm(CODEX_WORK_SECONDS)
            # A late worker must not keep Codex's input/output pipes open.
            null = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            os.close(null)
            sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
            from babel.lifecycle_dispatcher import main as dispatch_main
            dispatch_main(raw=raw, invocation=invocation)
            # Never forward unexpected child diagnostics or a traceback into
            # model context. Keep a valid advisory even on receiver warnings.
            response = json.loads(sys.stdout.getvalue())
            writer.send(json.dumps([response, bool(sys.stderr.getvalue())]).encode())
        finally:
            os._exit(0)  # Also closes the private reply socket on any failure.

    writer.close()
    with reader:
        remaining = deadline - time.monotonic()
        if remaining > 0:
            reader.settimeout(remaining)
            try:
                reply = reader.recv(65536)
            except TimeoutError:
                pass
            else:
                os.waitpid(pid, os.WNOHANG)
                if not reply:
                    raise OSError('Codex lifecycle worker unavailable')
                response, warning = json.loads(reply)
                if warning:
                    print('Babel lifecycle hook unavailable; existing task continues, pending evidence retained.',
                          file=sys.stderr)
                print(json.dumps(response) if time.monotonic() <= deadline else '{}')
                return
    # No late result can stop an active turn. The ordinary claim/receipt
    # path remains available and no mailbox readiness is asserted.
    print('{}')


def main():
    import sys
    import time
    deadline = time.monotonic() + CODEX_REPLY_SECONDS
    options = {}
    args = iter(sys.argv[1:])
    try:
        for arg in args:
            key, sep, value = arg.partition('=')
            if key not in ('--client', '--account-file') or key in options:
                raise ValueError
            options[key] = value if sep else next(args)
    except (ValueError, StopIteration):
        options = {}
    if set(options) != {'--client', '--account-file'} or options['--client'] not in ('claude', 'codex'):
        from babel.lifecycle_dispatcher import main as dispatch_main
        return dispatch_main()
    import json
    raw = sys.stdin.buffer.read(65537)
    try:
        if len(raw) > 65536:
            raise ValueError('Native hook input too large')
        data = json.loads(raw)
        if options['--client'] == 'codex':
            if not isinstance(data, dict):
                raise ValueError('Invalid Codex hook input')
            return codex_hook(raw, data, deadline)
        # Claude streams display deltas. Only the final one can complete
        # work. Avoid loading the lifecycle/database stack for each chunk.
        if (isinstance(data, dict) and data.get('hook_event_name') == 'MessageDisplay'
                and data.get('final') is not True):
            print('{}')
            return
        if isinstance(data, dict) and data.get('hook_event_name') == 'UserPromptSubmit':
            from babel.prompt_intake import submit, REPORTING_HINT
            result = submit(options['--account-file'], data)
            if result.get('reporting_hint'):
                print(json.dumps({'hookSpecificOutput': {'hookEventName': 'UserPromptSubmit', 'additionalContext': REPORTING_HINT}}))
            else:
                print('{}')
            return
    except (OSError, ValueError, KeyError):
        print('{}')
        print('Babel lifecycle hook unavailable; existing task continues, pending evidence retained.', file=sys.stderr)
        return
    from babel.lifecycle_dispatcher import main as dispatch_main
    return dispatch_main(raw=raw)


if __name__ == '__main__':
    main()
