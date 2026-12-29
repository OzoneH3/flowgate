#!/usr/bin/env python3
"""Read only archived campaign files. No API connection or workload launch."""
import argparse
import csv
import hashlib
import json
import math
import statistics
from pathlib import Path

from lifecycle import campaign
from observation import observe


class Audit:
    def __init__(self, source, daemon, pilot):
        self.source, self.daemon, self.pilot = source, daemon, pilot
        self.errors = []
        self.warnings = []
        self.controls = []
        self.blocks = []
        self.residents = []
        self.cycles = []
        self.cooldown = []
        self.cards = []
        self.inputs = []
        self.info = {}

    def check(self, condition, message, detail=""):
        if not condition:
            self.errors.append(dict(severity="FAIL",check=message,detail=str(detail)))

    def warn(self, message, detail=""):
        self.warnings.append(dict(severity="WARNING",check=message,detail=str(detail)))

    def load(self, path, *, timed=True):
        data = path.read_bytes()
        self.inputs.append(dict(file=path.name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
        rows = [json.loads(line) for line in data.splitlines()]
        if timed:
            times = [r["t"] for r in rows]
            self.check(all(math.isfinite(t) for t in times) and times==sorted(times),
                       "unordered or invalid timestamps",path.name)
        return rows

    def audit(self, root, events):
        try:
            log = self.load(root/"campaign")
            guest = self.load(root/"status")
            ui = self.load(events)
            probes = self.load(root/"sync",timed=False)
            self.check((root/"complete").is_file(), "missing terminal marker")
            self.check((root/"diagnostics").stat().st_size == 0, "guest diagnostics require inspection")
            for filename, names in (("timeline", {"timeline"}), ("windows", {"network"}),
                                    ("checkpoints", {"begin","checkpoint","cycle","finished"})):
                expected = [r for r in log if r["event"] in names]
                self.check(self.load(root/filename) == expected, "mirrored file mismatch",filename)
            campaign(self,log)
            observe(self,guest,ui,probes)
        except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError) as err:
            self.check(False,"incomplete or invalid record",f"{type(err).__name__} {err}")
        return self

    @property
    def verdict(self):
        if self.errors:
            return "FAIL"
        return "WARNING" if self.warnings else "PASS"

    def report(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        for label, rows in (("INPUTS", self.inputs), ("BLOCKS", self.blocks), ("CYCLES", self.cycles),
                            ("RESIDENTS", self.residents), ("COOLDOWN", self.cooldown),
                            ("CARDS", self.cards), ("FINDINGS", self.errors + self.warnings)):
            keys = list(dict.fromkeys(k for row in rows for k in row)) or ["no_records"]
            with (directory/(label+".csv")).open("w",newline="",encoding="utf-8") as f:
                out = csv.DictWriter(f, fieldnames=keys)
                out.writeheader()
                out.writerows(rows)

        passed = [r for r in self.cycles if r["verified"]]
        med = statistics.median(r["retirement_ms"] for r in passed) if passed else None
        measured = sum(r["nominal_s"] for r in self.blocks)
        parallel = sum(r["nominal_s"] for r in self.blocks if r["sessions"] >= 2)
        stats = dict(source=self.source, daemon=self.daemon,
                     operation="pilot" if self.pilot else "full",
                     checks=self.verdict, sustained="NOT TESTED" if self.pilot else self.verdict,
                     failures=len(self.errors), warnings=len(self.warnings), blocks=len(self.blocks),
                     scheduled_covered_s=measured, multi_permission_s=parallel,
                     verified_cycles=len(passed), crashes=sum(r["exit"]=="crash" for r in passed),
                     allowed=sum(r["action"]=="allow" for r in passed),
                     blocked=sum(r["action"]=="block" for r in passed), median_retirement_ms=med,
                     max_retirement_ms=max((r["retirement_ms"] for r in passed),default=None),
                     resident_sessions=len(self.residents), card_observations=len(self.cards),
                     late_cards=sum(r["late_or_unmatched"] for r in self.cards),**self.info)
        (directory/"summary.json").write_text(json.dumps(stats,indent=2,allow_nan=False)+"\n")
        report = [
            "# Desktop campaign continuity", "",
            f"**Sustained reliability {stats['sustained']}.** "
            f"{'Pilot checks' if self.pilot else 'Full campaign checks'} {self.verdict}.",
            "",
            f"Source `{self.source}`. Daemon SHA-256 `{self.daemon}`.",
            "",
            f"{len(self.blocks)} checkpointed windows cover {measured:,.2f} scheduled seconds. "
            f"{parallel:,.2f} seconds target two concurrent process permissions. "
            "Setup, additional control probes and network drains earn no extra exposure.",
            "",
            f"{len(passed)} cycles reconciled. {stats['allowed']} used Allow and {stats['blocked']} used Block. "
            f"{stats['crashes']} cycles exercised abrupt termination. "
            "Each includes an eight-member settlement, turnover, sibling control, retirement and relaunch.",
            "",
            f"{len(self.cards)} card observations, {stats['late_cards']} outside the matching tolerance. "
            "An IPC client drives the sustained decisions. Card observations can miss rapid changes "
            "or reflect separate controls. No action count is inferred from them.",
            "",
            f"{len(self.errors)} failed checks and {len(self.warnings)} review flags. See FINDINGS.csv and summary.json.",
            "",
            "Receiver checks reconcile the fixture's aggregate evidence and exit status. Individual packet IDs "
            "are validated in the guest. The raw traffic report covers independent network delivery and timing. "
            "Periodic observations cannot rule out events between samples. These tests cover process lifetimes "
            "and do not establish application-wide, Wine or commercial game support.",
        ]
        if self.pilot:
            report.insert(4,"**Smoke only.** Abbreviated cycles and fixed visibility cannot qualify four hours.\n")
        if self.errors:
            report.insert(4,"**Partial evidence.** Do not treat elapsed totals or scheduled conditions as verified.\n")
        (directory/"CONTINUITY.md").write_text("\n".join(report)+"\n")
        return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign",type=Path,required=True)
    parser.add_argument("--events",type=Path,required=True)
    parser.add_argument("--source",required=True)
    parser.add_argument("--daemon",required=True)
    parser.add_argument("--pilot",action="store_true")
    parser.add_argument("--out",type=Path,required=True)
    args = parser.parse_args()
    evidence=Audit(args.source,args.daemon,args.pilot).audit(args.campaign,args.events)
    stats=evidence.report(args.out)
    print(json.dumps(stats,sort_keys=True))
    return int(bool(evidence.errors))


if __name__=="__main__":
    raise SystemExit(main())
