# Experimental Wine socket observer

This is a read-only Linux server extension for isolated tests. It adds one abstract Unix sequenced-packet listener to an explicitly selected Wine server build. It never writes a rule or issues a verdict. The server alone cannot prove all Linux holders or the identity of a running application. Keep the provider gated, and leave installed runtimes untouched.

## Reproduce the build

Use a fresh output directory under this checkout's ignored `.workspace`. The build needs x86-64 little-endian Linux, unprivileged user namespaces, bubblewrap, a merged /usr, GNU C with ASan and UBSan, the usual Wine server build prerequisites, Python 3, Bash, Perl, Git, Make, Autoconf, Flex, Bison, binutils, file and tar. Allow at least 1,200 open descriptors for the synthetic capacity test. The fetch option needs curl and downloads upstream source archives. Local archive replay is offline.

From the directory containing this file, select one or more variants. Omitting the list builds all three.

```bash
root=$(git rev-parse --show-toplevel)
./replay "$root/.workspace/provider-run" fetch wine ge11 ge19
./replay "$root/.workspace/provider-repeat" "$root/.workspace/provider-run/downloads" wine
```

The script checks archive hashes before extraction. It uses disposable namespaces for extraction, preparation and compilation. It only builds the server target and runs a synthetic fixture. It never launches Wine or installs files. The generated patches, compiler logs and ELF hashes remain in the output directory. Set FG_BUILD_ROOT to the original absolute output path under .workspace when repeating with a different destination on the same toolchain. This assigns the compiler's virtual path inside the mount namespace, since embedded source names affect the binary hash.

A trusted local source already prepared by a previous replay can also serve as input. Use `tree:/absolute/path/to/wine.src` as the second argument with only the corresponding variant. Use `./apply.py wine prepared-source new-output-tree` to apply the extension without building. The server source and protocol header must match the pinned digest. This check covers those files only. Use trusted trees or replay from the pinned archives.

| Key | Source | Protocol |
|---|---|---:|
| wine | [Wine 11.23](https://github.com/wine-mirror/wine/tree/wine-11.23) | 988 |
| ge11 | [GE-Proton11-11](https://github.com/GloriousEggroll/proton-ge-custom/tree/c0c2ee35e6d4d3bff4d39c6246ac46636434feb8) with its pinned Valve Wine source | 938 |
| ge19 | [GE-Proton11-19](https://github.com/GloriousEggroll/proton-ge-custom/tree/ba902ccae8f8a56cce149154490078c8f0b780be) with its pinned Valve Wine source | 938 |

For GE, valve.py applies the server and protocol patch subset in release order and regenerates the request header. A raw Valve checkout alone does not provide the required protocol and user-thread accounting. This does not rebuild a Proton distribution.

## Trust boundary

The abstract address is `@flowgate.wine.v1.<server-pid>`. The server trusts local UID 0 in its namespace. Any such process can read observations and consume slots. Its client must authenticate the broker executable, generation, connected and message credentials, both Unix peers, the Windows process and the complete current kernel holder set. A matching PID or an abstract name alone provides no authority.

Requests contain four little-endian 64-bit words. They carry magic 0x31475746, operation 1 or 2, SO_COOKIE and kernel inode. Replies echo those fields and append Windows PID, creation FILETIME, Linux PID and process message channel inode. Failure closes the connection. Operation 1 supplies one observation. Operation 2 also holds the connection until execution ends or the watch is lost. Unexpected data, EOF, hangup, errors, observer loss and either process ending must invalidate the watch. A watch cannot substitute for fresh verification on each new socket.

The server requires one local handle, no matching global handle, one object handle and one installed broker descriptor for the socket. It rejects pending messages on the inspected process message channels. It cannot enumerate kernel-queued rights elsewhere or prevent a transfer after observation. A process observation covers only the specific execution. It does not extend to launchers, other clients, helpers or related applications.

The scan is bounded to 4,096 processes and message channels, 262,144 handle entries including globals, 4,096 socket entries and 16,384 broker fd entries. Up to 576 watches or pending peers may coexist. An incomplete request expires after 250 ms. A refusal supplies no positive ownership evidence. The synthetic fixture exercises malformed input, ambiguous holders, queued messages, capacity limits and teardown under ASan and UBSan. It models process tables and the event loop. Real runtime and receiver qualification are separate requirements.
