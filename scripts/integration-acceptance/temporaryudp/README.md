# Temporary UDP v1 guest acceptance

Use **only** a fresh disposable Linux guest pair on one or two private virtual Ethernet segments. The daemon guest starts and stops actual protection. The independent receiver has no daemon. The ordinary Go suite skips this fixture. Do not run these commands against an installed service. The scripts do not install packages, create networks or provision VMs.

| Link | Daemon guest | Receiver guest |
|---|---|---|
| `ens18` | `52:54:00:f6:02:01`, `10.77.1.1/24` | `52:54:00:f6:02:02`, `10.77.1.2/24` and `10.77.1.3/24` |
| `ens19` | `52:54:00:f6:03:01`, `10.77.2.1/24` | `52:54:00:f6:03:02`, `10.77.2.2/24` |

The pair requires the daemon's normal Linux protection prerequisites, including matching runtime libraries, nftables, a kernel with the required BPF, TCX, cgroup and NFQUEUE facilities, a mounted bpffs and a fresh policy database. Use an isolated management path. Enable the selected links before starting the daemon. For a single-device test the daemon guest must have only `lo` and `ens18`. Use a serial console or an established private control session. Do not rely on a new SSH connection to the protected Ethernet device. For the one-link case omit `ens19`, set `FLOWGATE_UDP_GUEST=isolated-single` on both sides, and pass `--udp-receiver-interfaces ens18`. The two-link example below uses `isolated-pair`. Both layouts bind the same two independent receiver addresses on `ens18`. The independently running Python receiver accepts only the expected client and returns a test tag only to its observed source. Use Python 3 and a current Go toolchain. Build the client once from the same source as the daemon.

```sh
go test -c -o build/api.test ./scripts/integration-acceptance/temporaryudp
```

Use a tagged daemon built after `sh scripts/build-socket-authorization.sh`. Place it and `api.test` in a clean guest working directory. Copy `client.py` to that directory, and `peer.py` to the receiver guest. Start the receiver as a non-root account in its guest.

```sh
FLOWGATE_UDP_GUEST=isolated-pair python3 -u peer.py
```

In the daemon guest only, use a root-owned private socket directory with mode 0711 and a fresh root-owned database directory with mode 0700. Start the daemon as root in the foreground. Leave protection stopped until the client opens its independent control connection.

```sh
./flowgate serve --uid 1000 --administrator --allow-protection \
  --udp-receiver-interfaces ens18,ens19 --temporary-udp --decision-timeout 8s \
  --socket /run/phase-case/main.sock \
  --database /var/lib/phase-case/flowgate.db \
  --protection-state /var/lib/phase-case/protection.json \
  --evaluation-state /var/lib/phase-case/evaluation
```

From a second console as UID 1000 in the daemon guest, run **one case per fresh daemon**. The client starts continuous protection in both directions, runs the test and stops that same protection instance in cleanup. It refuses to attach to an already active instance. Save the two consoles independently.

```sh
FLOWGATE_UDP_GUEST=isolated-pair python3 client.py ./api.test /run/phase-case/main.sock Guest
```

* `Guest` covers retained and discarded originals, default Block, exact and changing addresses, monitor denial, stale previews, expiry, advance, End, reply binding and outcome consistency.
* `Concurrency` submits competing decisions and exercises lost acknowledgements and recovery by receipt.
* `Limits` checks overlapping scopes, slot and queue limits, and bounded history.
* `Automatic` verifies explicit opt-in, off-zone refusal, notifications, cooldown, stale actions, retained approval, retry-only confirmation and opt-out.
* `AutomaticIdle` cancels a waiting reader, allows a higher-priority watch to expire while disconnected and checks the next automatic question. Allow at least 121 seconds.
* `AutomaticPeers` checks that repeated attempts cannot replay originals or expand a confirmed exact peer. A second peer invalidates the first preview.
* `ReadingTime` exercises a retained deadline, future-send acknowledgement, stale input and the longer interactive token. Allow 45 seconds.
* `WatchExpiry` spends a full watch lifetime without traffic. Allow more than 120 seconds.

Repeat with `--socket-authorization` for the separate accelerated configuration. Match the random run tag in each client log to the independent peer's receipt records and the client's response labels. Require live positive controls alongside expected absences. A successful IPC response cannot substitute for either log. All addresses, interface names, MACs and service ports here belong only to the fixture.

## Reply idle and natural expiry

Run the additional case on the same isolated pair, with a fresh enrolled
daemon and the independent receiver from above.

```sh
FLOWGATE_UDP_GUEST=isolated-pair python3 client.py ./api.test /run/phase-case/main.sock ReplyIdle
```

The client explicitly requests a custom duration eight seconds beyond the
advertised reply-idle limit. It checks the granted scope, permission ID,
epoch and daemon timestamps. Only local status reads occur during the idle
window. The peer sends the same reply before and after that window. After
the idle rejection a fresh permitted send restores replies on the same
socket. The test then requires natural expiry in the inventory and history,
a denied send, fresh approval, explicit End and another denied send. Allow
the actual grant duration plus setup and cleanup. The guest test timeout is
180 seconds. This opt-in API for unidentified traffic is independent of
ordinary identified UDP Once and of extended traffic monitoring.

When qualifying an archive, extract its backend without running the
installer. Use that exact flowgate executable in the invocation above.
Record its SHA-256, confirm the build and executable digest in the Go
test output, and require a named PASS for the selected case. Build the
test client from the corresponding source revision. Do not rebuild the
daemon for this check.
