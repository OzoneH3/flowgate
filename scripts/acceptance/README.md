# Opt-in desktop and receiver acceptance

Use a fresh short-path copy of the tested commit, empty .workspace and
a private profile. Record the commit and executable SHA-256 values.
Verify the archive, installer and manifest. Set BIN to the absolute path
of its extracted backend/flowgate and DIGEST to its verified manifest hash.

```sh
set -eu
printf '%s  %s\n' "$DIGEST" "$BIN" | sha256sum -c -
```

## Desktop

Use a private Wayland compositor and D-Bus session as a non-root user.
Install the locked Electron dependencies, including Electron. Run the
synthetic controller and display fixtures without any real endpoints.

```sh
(cd electron && npm ci && npm run build)
node --test electron/test/daemon-udp-fixture.test.cjs
node electron/test/rule-clicks-workflow.mjs
node electron/test/daemon-udp-display.mjs
```

The extra window is the idle prompt shell. The synthetic server tests
presentation only. For real measurement, have a separate fixture owner
run [daemon-udp-isolated.py](daemon-udp-isolated.py) in a disposable guest
with private mount and network namespaces. Use a fresh RUN directory
under .workspace, the desktop account IDs and
`--binary "$BIN" --hold --traffic --run "$RUN" --uid "$uid" --gid "$gid"`.
Stage the matching udp-collector in .workspace. Add `--kernel` for the
active case with BPF support and private /run/flowgate-api and
/var/lib/flowgate mount targets. See the [isolated check
wrapper](../checks/check-daemon-udp.sh) for prerequisites and denied-BPF
setup. It builds its own artifacts. Invoke the Python fixture directly
when supplying an archive. Wait for ready.json. Both API sockets and the
receiver file must be accessible to the isolated UI under its checkout.
Run the following command as the socket owner.

```sh
FLOWGATE_UDP_UI_ENDPOINT="$RUN/api/daemon.sock" FLOWGATE_UDP_UI_SHA256="$DIGEST" \
 FLOWGATE_UDP_UI_EXPECT=active FLOWGATE_UDP_UI_RECEIVER="$RUN/receiver.json" \
 node electron/test/daemon-udp-workflow.mjs
```

Repeat with the denied fixture and FLOWGATE_UDP_UI_EXPECT=failed.
Keep the fixture running through Stop. Check its exit code and cleanup.
Start and Stop here control measurement independently of the firewall.

For Qt use Qt 6 development tools, CMake, Go and the isolated namespace
prerequisites of [desktop-lab.py](desktop-lab.py) as a non-root user.

```sh
go build -o build/flowgate-demo-receiver ./fixtures/native
cmake -S desktop -B build/desktop -DCMAKE_BUILD_TYPE=Debug
cmake --build build/desktop --target exactjson-test snapshot-test desktop-test
export FLOWGATE_TEST_BINARY="$BIN" QT_QPA_PLATFORM=offscreen
build/desktop/exactjson-test
build/desktop/snapshot-test
build/desktop/desktop-test
```

## Receiver modes

Use a disposable Linux guest with root, nftables, NFQUEUE, conntrack,
iproute2, veth, IPv4 and IPv6, Python 3 and Go. Keep assertions enabled.
Run each mode alone in a fresh directory. A missing prerequisite or
timeout fails the attempt. Do not retry refused mutations automatically.

```sh
CGO_ENABLED=0 go build -buildvcs=false -o build/process-rule ./fixtures/process-rule
for mode in zones-unknown udp-effects; do
  sudo env FLOWGATE_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
    FLOWGATE_FIXTURE_SHA256="$DIGEST" timeout -k 6 75 \
    unshare --net --mount --fork bash -ec 'ip link set lo up
    python3 -Bu scripts/acceptance/process-rules-isolated.py --binary "$1" \
      --native build/process-rule --run ".workspace/$2" "--$2"' _ "$BIN" "$mode"
done
```

The unknown-zone case checks both directions against private receivers.
UDP effects covers competing clients, expiry and held packets. Also run
`--ask` by itself for the whole-application Ask and eligible Once controls.
For unidentified temporary permissions use the separate
[isolated pair](../integration-acceptance/temporaryudp/README.md) with
Guest and ReplyIdle. Observe the actual granted lifetime, reply idle,
expiry, fresh approval and explicit termination.
