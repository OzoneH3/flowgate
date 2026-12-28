# TCP journal audit

Run these commands from the repository root with Python 3.

```sh
python3 -B -m unittest discover -s scripts/acceptance/performance
python3 -B scripts/acceptance/performance/tcp_journal.py path/to/trial.gz
```

The offline reader accepts one gzip JSON journal from the isolated receiver lab.
It checks the original 512/512/2048 burst schedule or the fixed-rate schedule
described in [opener](opener/README.md). It requires the trial tag, start time
in microseconds, duration in seconds, web rate, web sender records and both
peer batches (hits and late). Each web token must match the sequence, source
endpoint and destination port. The peer records receipt of a payload. A late
batch indicates when records were collected, not the cause of any delay.

Divide each deadline count by scheduled, including work refused at the
generator. Start-to-connect percentiles cover established connections only.
The senders assign Local only after successful dial. Connect alone also
records when failed dials returned. A successful dial can still fail during
exchange. Neither a long dial nor a missing peer record identifies a SYN
retry, a policy decision or a particular queue drop. Timeout flags are
unavailable in legacy rows.

A malformed journal or unconfirmed successful echo exits nonzero. A valid
journal may describe a failed workload. Evaluate its counts separately.

## UDP latency during connection waves

Compare two historical burst journals from the same configuration.

```sh
python3 -B scripts/acceptance/performance/udp_overlap.py reference.gz candidate.gz
```

The two inputs must use the historical 20-second schedule with 3,440 gaming
and 1,000 voice datagrams. Each TCP wave runs from the first observed dial
start to the last exchange end, including failed exchanges. An unstarted
opening invalidates that wave measurement. The reader checks UDP sequence
numbers, scheduled offsets, clock origins, peer tuples and replies. It counts
a repeated marker once and uses the earliest reply.

* `all` includes the full schedule.
* `active` and `quiet` partition each run by actual UDP start time.
* `common` selects the same scheduled IDs in both runs using the intersection
  of their wave intervals. The `active` count within this selection shows
  how many actually started inside a wave on each side.

Use `offered` as the denominator for each `by_*ms` count. These deadlines
begin at the scheduled send time, including sender lateness. RTT percentiles
use actual send time and only packets with replies. They are null for an
empty sample. Even the common selection can encounter different instantaneous
opening rates because each TCP wave has a concurrency limit.
