<img src="electron/assets/flowgate.png" alt="" width="80" align="right">

# FlowGate

FlowGate shows which applications are using the network on Linux. You can
review connection requests, save firewall rules and set traffic limits.

## Start here

**Already installed?** Open **FlowGate** from the application menu or run
`flowgate-ui --show` as your desktop user. For a terminal, run `flowgate-tui`.
Both clients use the same system service. To explore without connecting
to it, run `flowgate-tui --demo`.

**Installing from source?** Check the [requirements](docs/STANDALONE-RELEASE.md#requirements)
for x86-64 Linux with systemd. From a clean Git checkout, run this as the
intended desktop administrator.

```sh
make update
```

This builds and verifies the package, then uses sudo to install or update
the system service. A fresh install starts in **Monitoring**. An update
preserves the configured protection mode. For an offline install, use the
[verified package instructions](docs/STANDALONE-RELEASE.md#install-a-downloaded-package-offline).

## First desktop session

1. Open **Activity** and select an application to inspect its processes,
   sockets and sampled traffic.
2. Before enforcing rules, review [essential networking](docs/ESSENTIAL-NETWORKING.md).
   In the firewall menu choose **Incoming only** or **Incoming + outgoing**,
   then **Check readiness** and **Start protection**.
3. In **Pending requests**, check the program, user, direction and endpoints.
   Choose a one-time decision or review exactly what a saved rule will cover.
   Check **Decision log** for the result.

**Stop protection** returns to monitoring. Closing a client leaves the service
running. Unanswered requests can expire while the interface is closed.

## Guides

| Task | Where to look |
| --- | --- |
| Explore the interface | [Desktop](electron/README.md) · [Terminal and offline demo](docs/TUI.md) |
| Manage access | [Rules and permissions](docs/RULES.md) · [Network zones](docs/AUTOMATIC-ZONES.md) · [Wine and Proton](docs/WINE.md) |
| Understand results | [Decisions](docs/DECISION-LOG.md) · [Traffic, usage history and limits](docs/TRAFFIC.md) |
| Troubleshoot or recover | [Diagnostics](docs/DIAGNOSTICS.md) · [Recovery and removal](docs/STANDALONE-RELEASE.md#recovery-and-removal) |
| Develop and test | [Daemon API](docs/API.md) · [Enforcement](docs/SEMANTICS.md) · [Build and test scripts](scripts/README.md) |
