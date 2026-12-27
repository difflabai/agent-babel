"""Exact operator-approved peers. Keep prompt intake free of HTTP/SQLite imports."""
import json
import os
import pwd
import re
import stat

POP_PEERS = frozenset(('mikkel@pop-os', 'work@pop-os'))
DEFAULT_PEERS = POP_PEERS | {'ntc@laptop'}
EXTRA_FILE = '/etc/agent-babel-peers.json'
PAIR = re.compile(r'[a-z_][a-z0-9_-]{0,31}@[a-z0-9][a-z0-9.-]{0,62}')


def extra_peers(path=EXTRA_FILE):
    # The path is fixed in production. No environment, user or repository
    # configuration can extend the server's peer set. Policy must also enable
    # each account/client pair and the private operator must authenticate it.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return frozenset()
    try:
        info = os.fstat(fd)
        if (info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_size > 4096):
            raise ValueError('Expected a root-managed peer list')
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise ValueError('Peer list too large')
    peers = json.loads(raw)
    if (not isinstance(peers, list) or len(peers) > 32
            or any(not isinstance(p, str) or not PAIR.fullmatch(p) for p in peers)
            or len(set(peers)) != len(peers)):
        raise ValueError('Expected exact, unique UNIX account and host pairs')
    return frozenset(peers)


EXTRA_PEERS = extra_peers()
PEERS = DEFAULT_PEERS | EXTRA_PEERS


def approved_owner(peer):
    if not isinstance(peer, str) or peer not in PEERS:
        return False
    name = pwd.getpwuid(os.getuid()).pw_name
    if name != peer.split('@')[0]:
        return False
    # In particular a copied home on a second host must not select its old
    # mailbox. The enrollment transport independently checks every hostname.
    if EXTRA_PEERS:
        current = name + '@' + os.uname().nodename
        if peer in EXTRA_PEERS or current in EXTRA_PEERS:
            return peer == current
    return True
