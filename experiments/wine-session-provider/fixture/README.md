# Controlled Windows execution fixture

These actors and the offline checker exercise separate, outgoing, IPv4 TCP and
UDP process permissions. Use disposable isolated Linux guests with fresh Wine
prefixes, a dedicated unprivileged user, the matching server and a private
network peer. Never run these actors in a personal prefix.

## Build the actors

Run `./build "$(git rev-parse --show-toplevel)/.workspace/session-actors"`
from this directory. The cross-build uses clang, LLD and the Wine Windows
headers and libraries under /usr. It emits four distinct PE files. The role
forms part of each payload and trace. The binaries have no policy access.

The guest harness creates empty control and trace files. It supplies their
Windows paths in FG_CTRL and FG_TRACE. Optional FG_CHILD, FG_CHILD_CTL and
FG_CHILD_TRACE let a persistent launcher start another actor. FG_IN records
received payloads. FG_SHARE points to a per-test exchange file for testing
duplicate Windows socket handles. Use only a cooperating fixture child in
the same disposable environment. All paths are under the guest run directory.

Each control is one space-padded 128-byte ASCII record ending in a newline.
Fields are command ID, operation, local port, peer port, count, rate in Hz
and hold time in ms. The actor binds 10.79.0.1 and targets 10.79.0.2.
Each send carries role, Windows PID, command ID, iteration and local port,
delimited by slashes. The trace adds tick and absolute FILETIME observations.
Use a peer that records the entire token and tuple in its own network namespace.

| Operation | Action |
|---|---|
| 0, 4 | Exit or release the current socket |
| 1, 2, 5, 7 | UDP new, replace per send, reuse, or connect |
| 3 | New TCP connection with a six-second connect timeout |
| 8, 9 | Receive UDP or accept TCP |
| 10 | Paced UDP and verify echoes |
| 11, 12 | Duplicate to the Windows PID in the peer field or import |

## Replay the evidence

Use Python 3.10 or later. Run the checker on a copy of the qualification
evidence with independently recorded build hashes. It reads files only.

```bash
python3 -B verify.py "$evidence" "$commit" "$daemon_sha256" \
    "$wine_sha256" "$ge11_sha256" "$ge19_sha256"
```

The twelve run directories are named cg followed by w, p or q for the three
providers, then an optional tcp, then allow or block. Each starts without
rules or active permissions. Submit command 1, confirm only its exact service
and address, then submit command 2 from a new socket. For UDP, also send 3
to another service and 4 to the original service. Revoke and issue 5 on the
existing UDP socket. For both protocols issue 6 on a fresh socket. Decide
the unrelated service and each post-revocation prompt with Block once.

The checker pairs the exact IPC requests and responses with the process and
holder evidence, generation-specific final decision records and independent
peer receipts. It rejects missing, unexpected or duplicate records in these
checks, including same-socket replay after End now. A successful replay
covers the single-protocol cases only. Separate campaigns cover process exit,
prefix isolation, repeated launches and sustained traffic.
