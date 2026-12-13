# Proton launcher regression check

The [runner](../scripts/checks/check-proton-launcher.sh) exercises an
installed `lwp` launcher with copied Proton and UMU runtimes, disposable
prefixes and synthetic Windows clients. Run it from a development checkout
with the build prerequisites, namespaces, `ip`, a compatible launcher and
an initialized disposable prefix. Do not select a live game prefix.

Set these environment variables to absolute paths.

| Variable | Required content |
| --- | --- |
| `FLOWGATE_TEST_PROTON` | Proton directory containing `proton` |
| `FLOWGATE_TEST_UMU_RUNTIME` | `steamrt3` or `steamrt4` directory containing `umu` |
| `FLOWGATE_TEST_PREFIX_SOURCE` | Initialized compatibility directory under `.workspace` containing `pfx/system.reg` |
| `FLOWGATE_TEST_LWP` | Optional launcher path. The default comes from `command -v lwp`. |

Run each protocol separately. Copies can take substantial disk space.

```sh
scripts/checks/check-proton-launcher.sh
FLOWGATE_TEST_PROTOCOL=udp scripts/checks/check-proton-launcher.sh
```

The wrapper builds the observer, daemon and fixture client. It runs the
[acceptance script](../scripts/acceptance/proton-launcher-regression.py)
in private namespaces and prints a fresh evidence directory.

Compare request IDs, process generations, socket evidence, saved scopes,
verdicts and receiver payloads. Check both synthetic applications in one
prefix and the same executable in a second prefix. An Allow for the first
target must not transfer to its sibling or another prefix. Check the
receiver again after teardown. Preserve failures separately from repeats.

Report the protocol, runtime, prefix cases and decision scope actually
exercised. A remembered-rule result leaves the behavior of ordinary Once
untested. This harness cannot establish native popup behavior.
