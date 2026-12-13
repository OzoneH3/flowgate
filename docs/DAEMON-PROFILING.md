# Capture daemon CPU activity

Use the installed binary and the administrator account authorized on the
writable primary endpoint. Check for `daemon-profile-v1`. The profiler
samples the daemon process without restarting it. It opens no HTTP listener.
Only one CPU capture can run at a time.

## Capture

Choose a **new** private output directory under an existing writable parent.
This example runs from a development checkout with `.workspace` present.

```sh
fg=/usr/local/lib/flowgate/current/flowgate
socket=/run/flowgate-api/daemon.sock
"$fg" profile status --socket "$socket"
"$fg" profile capture --socket "$socket" --seconds 30 --output "$PWD/.workspace/profile-quiet"
```

Run the capture again with a different directory during the workload.
Durations are 5–60 seconds with a 30-second default. The CLI creates
the directory with mode 0700 and refuses to overwrite an existing one.
Check the returned generation, capture ID and state. A completed capture
normally includes `cpu.pprof` and `summary.json`.

For asynchronous use, `profile start` takes `--seconds`. Check `profile status`
for the exact capture ID. Use `profile stop --id ID` for that capture or
`profile fetch --id ID --output NEW_DIRECTORY` after completion. Include
`--socket` each time. If a response is lost, inspect status before acting.

## Interpret the results

Use the matching binary with `go tool pprof -top` or `go tool pprof -top -cum`.
Compare equal intervals and inspect the summary for capture problems.
Sampling adds overhead. A daemon CPU profile does not measure application
startup time, remote latency or CPU used in separate helpers. Treat
profiles and local diagnostics as sensitive.

[CLI and output checks](../cmd/flowgate/profile.go) · [Daemon profiler](../internal/serveprofile) ·
[API](API.md)
