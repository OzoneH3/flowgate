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
