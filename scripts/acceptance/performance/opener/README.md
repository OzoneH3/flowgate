# Bounded fixed-rate TCP sender

This opt-in companion to the isolated FlowGate performance lab runs as
the web process in a disposable fg-measure-1 guest (uid 1000). The peer
must independently record source tuple, token and receipt time, then echo
each line unchanged on 10.79.0.2 ports 43201–43203. Use the private veth
and far namespace documented with the campaign. Do not route the test
subnet off the guest. The process opens an ephemeral loopback listener
as a stable observation target for the rule editor. It grants no permissions.

Run the scheduler tests with
`go test -race ./scripts/acceptance/performance/opener`.
From the same source build the client with
`CGO_ENABLED=0 go build -trimpath -o build/web ./scripts/acceptance/performance/opener`.
Supply the binary to the guest harness as web. No guest or network is
required for the tests.

The sender announces web on stdout. For each stdin line supply a unique
tag, a guest Unix nanosecond start time up to five seconds ahead, arrivals
per second (1–800) and whole seconds (1–90), separated by spaces.
The per-run limit is 36,000 arrivals.
Use rates above 400 only after a lower-rate control.
The sender returns one JSON object with StartUs and a Sent array indexed by sequence.
Goal, Dispatch, Start, Connect and End are microseconds relative to the
agreed start. Each operation uses an independent connection, four seconds
for dial and up to four more for echo. The exact payload is
`tag/web/sequence` followed by a newline. TCP ports rotate by sequence
modulo three. A missing or mismatched echo cannot count as success.

Never records arrivals refused by the generator's 512-slot limit. These
slots stay in the offered denominator. Zero Start and Connect fields alone
are ambiguous. Check Never and Local before computing dial latency.
Timeout covers either network deadline. Any missed arrival invalidates a
capacity claim. Report scheduler lateness and deadlines from Goal alongside
the conditional Start-to-End distribution. Cross-check source, destination,
sequence and payload against the independent peer even on error.
