#!/usr/bin/env python3
"""Collect only synthetic run files, then summarize or replay them offline."""
import argparse
import csv
import hashlib
import io
import json
import re
import shutil
from collections import defaultdict
from pathlib import Path
from statistics import median

MATRIX = ('800x600x100 1024x768x100 1024x768x125 1280x720x100 1280x720x150 '
          '1366x768x100 1366x768x125 1920x1080x100 1920x1080x125 1920x1080x150 '
          '1920x1080x175 1920x1080x200 2560x1440x150 2560x1440x200').split()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hashes(path):
    return {f: h for h, f in (line.split('  ', 1) for line in path.read_text().splitlines())}


def collect(source, target, arms, gui_root):
    for arm in arms:
        if not re.fullmatch('[a-z][a-z0-9-]*', arm):
            raise ValueError(arm)
        gui = gui_root / arm / 'gui'
        dest = target / arm
        dest.mkdir()
        shutil.copyfile(gui / 'matched-manifest.json', dest / 'matched-manifest.json')
        for run in sorted((source / arm).iterdir()):
            if not run.is_dir():
                continue
            if run.name not in ('churn', 'film', *MATRIX) and not re.fullmatch('(sessions|compact)-[0-9x]+', run.name):
                raise ValueError(run.name)
            out = dest / run.name
            out.mkdir()
            for item in run.iterdir():
                if item.is_file() and not item.is_symlink() and (
                    item.name in ('report.json', 'harness.sha256', 'identity.sha256', 'activity.mp4')
                    or re.fullmatch('[a-z0-9-]+[.]png', item.name)
                ):
                    shutil.copyfile(item, out / item.name)
            history = []
            for line in (run / 'kwin.log').read_text(errors='replace').splitlines():
                event = re.search(r'FLOWGATE_PROMPT_(HELD|CONFIRMED|UNCONFIRMED|RESIZED) (.*)', line)
                if event:
                    state, raw = event.groups()
                    data = json.loads(raw) if raw.startswith('{') else {}
                    history.append(dict(state=state, area=data.get('area'), geometry=data.get('geometry')))
            (out / 'compositor.json').write_text(json.dumps(history, indent=1) + '\n')
            for name, h in hashes(out / 'identity.sha256').items():
                file = (gui / name).resolve()
                if not file.is_relative_to(gui.resolve()) or digest(file) != h:
                    raise ValueError(f'Changed component {name} in {arm}')


def phase(arm, name, size, frames):
    # Startup frames have no baseline. Keep deliberate interruptions separate.
    events = [f for f in frames if f['kind'] != 'start']
    timed = [f for f in events if 'rendererMs' in f and f['changes'] == 1]
    result = dict(arm=arm, phase=name, sockets=size, steps=len(events), timed=len(timed))
    for kind in ['app', 'proc', 'socket']:
        for metric in ['joined', 'left', 'surviving', 'replaced', 'rankChanged']:
            result[f'{kind}_{metric}'] = sum(f['counts'][kind][metric] for f in events)
    for k in ['selectionReset', 'inspectorChanged', 'lostFocus', 'changedWidths', 'duplicates', 'unsafeRetained']:
        result[k] = sum(f[k] for f in events)
    result['expansionLost'] = sum(len(f['expansionLost']) for f in events)
    result['gameMovePx'] = max((abs(f['anchorShift']) for f in events if f['anchorShift'] is not None), default=None)
    result['scrollPx'] = max((abs(f['scrollDelta']) for f in events), default=None)
    result['topVisiblePx'] = max((abs(f['anchorDelta']) for f in events if f['anchorDelta'] is not None), default=None)
    for key in ['keptVisibleDelta', 'keptLiveDelta']:
        values = [abs(f[key]) for f in events if f.get(key) is not None]
        result[key+'Measured'] = len(values)
        result[key+'MaxPx'] = max(values, default=None)
    result['maxRetained'] = max(f['retained'] for f in frames)
    result['lastRetained'] = frames[-1]['retained']
    result['maxFrameGapMs'] = round(max((f['rafGap'] for f in events), default=0), 2)
    result['longTasks'] = sum(f['long'] for f in events)
    result['maxLongMs'] = max((f['maxLong'] for f in events), default=0)
    result['layoutShiftSum'] = round(sum(f['shifts'] for f in events), 6)
    for k in ['TaskDuration', 'LayoutDuration', 'ScriptDuration', 'RecalcStyleDuration',
              'observedToSummaryMs', 'observedToSampleMs']:
        values = [f[k] if k in f else f['rendererMs'][k] for f in timed if k in f or k in f['rendererMs']]
        result[k + 'MedianMs'] = round(median(values), 3) if values else None
        result[k + 'MaxMs'] = max(values, default=None)
    return result


def checks(arm, groups, frames):
    """Output failed assertions as evidence without erasing any adverse run."""
    def check(label, actual):
        return dict(arm=arm, check=label, result='PASS' if actual else 'FAIL')

    live = [f for f in frames if f['type'] == 'churn']
    rank = groups['rank', 250]
    yield check('Seven active sort updates', len(rank) == 8 and len({f['game']['rate'] for f in rank}) >= 6)
    yield check('Selected application stays fixed during rate changes',
                len(rank) == 8 and all(f['game']['sameNode'] and f['game']['y'] == rank[0]['game']['y']
                                        and f['selected'] == rank[0]['selected'] and not f['lostFocus']
                                        for f in rank[1:]))
    yield check('All inventory sizes and views completed',
                all(len(groups[view, n]) == 4 for n in [25, 100, 250, 500, 1000]
                    for view in ['collapsed', 'app', 'proc', 'expanded', 'download', 'upload', 'filter']))
    yield check('No duplicate IDs or actionable retained rows',
                live and all(not f['duplicates'] and not f['unsafeRetained'] for f in live))
    visible = groups['visibility', 250]
    yield check('Brief observation gap retains an inert application shell',
                len(visible) == 2 and visible[0]['game']['retained'] and visible[-1]['game']['live']
                and rank and visible[-1]['selected'] == rank[0]['selected'])
    dormant = groups['settle', 1000]
    yield check('Retained rows clear after six unchanged refreshes',
                len(dormant) == 7 and dormant[-1]['retained'] == 0)
    udp = groups['udp', 100]
    yield check('Persistent UDP socket remains selected',
                len(udp) == 4 and all(f['server']['live'] and f['selected'] == 'socket-16-0' for f in udp))
    stale = [f for f in frames if f['type'] == 'reuse-check']
    yield check('New owner of same socket ID does not inherit focus',
                len(stale) == 1 and stale[0]['matches'] == 1 and stale[0]['selected'] != 'socket-0-0')
    control = [f for f in frames if f['type'] == 'positive-control']
    yield check('Positive control detects replacement, reordering and focus loss',
                len(control) == 1 and control[0]['lostFocus'] and control[0]['counts']['app']['rankChanged']
                and control[0]['counts']['app']['replaced'])
    link = groups['transport', 100]
    yield check('Observer interruption removes live state and reconnects',
                len(link) == 3 and not link[1]['game']['live'] and link[-1]['game']['live'])



def summarize(target):
    gallery, phases, geometry, results, regression = {}, [], [], [], []
    for arm_path in sorted(target.iterdir()):
        if not (arm_path / 'matched-manifest.json').is_file():
            continue
        arm = arm_path.name
        meta = json.loads((arm_path / 'matched-manifest.json').read_text())
        runs = {}
        gallery[arm] = dict(revision=meta['source'], runs=runs)
        for folder in sorted(arm_path.iterdir()):
            if not folder.is_dir():
                continue
            name = folder.name
            identity = hashes(folder / 'identity.sha256')
            if digest(arm_path / 'matched-manifest.json') != identity['matched-manifest.json']:
                raise ValueError(f'Manifest mismatch in {folder}')
            data = json.loads((folder / 'report.json').read_text())
            if data.get('display', {}).get('version') != meta['version']:
                raise ValueError(f'Electron version mismatch in {folder}')
            frames = data['observations']
            issues = [f['label'] for f in frames if f['type'] == 'visual-error']
            shots = [p.stem for p in sorted(folder.glob('*.png'))]
            confirmed = data.get('compositor', {}).get('confirmed', [])
            runs[name] = dict(shots=shots, issues=issues, movie=(folder / 'activity.mp4').is_file())
            placement = json.loads((folder / 'compositor.json').read_text())
            controls = [f['type'] for f in frames if 'control' in f['type']]
            results.append(dict(arm=arm, revision=meta['source'], run=name,
                                finished=bool(data.get('finished')), page_errors=len(data['errors']),
                                visual_errors=' '.join(issues), positive_controls=' '.join(controls),
                                placement_confirmations=len(confirmed), placement=' '.join(e['state'] for e in placement),
                                screenshots=len(shots),
                                main=identity['electron/dist/main.cjs'], renderer=identity['electron/dist/renderer.js'],
                                runtime=identity['runtime/electron'], harness=digest(folder / 'harness.sha256')))
            if name == 'churn':
                groups = defaultdict(list)
                for f in frames:
                    if f['type'] == 'churn':
                        groups[f['phase'], f['count']].append(f)
                phases.extend(phase(arm, *key, group) for key, group in groups.items())
                if data.get('finished'):
                    regression.extend(checks(arm, groups, frames))
                else:
                    regression.append(dict(arm=arm, check='Interrupted run', result='NOT TESTED'))
            for f in frames:
                if f['type'] != 'visual':
                    continue
                signals = {k: len(f[k]) for k in ['unreachable', 'overlap', 'occluded', 'clipped', 'untabbable', 'overflow']}
                geometry.append(dict(arm=arm, run=name, screen=f['label'], width=f['viewport'][0],
                                     height=f['viewport'][1], scale=f['factor'], controls=f['size'][0],
                                     disabled=f['size'][1], documentOverflow=f['documentOverflow'],
                                     nested=f['scrollDepth'], **signals, lowText=f['empty']))
    if not results:
        raise ValueError('No run records')
    for title, rows in [('PHASES', phases), ('VISUAL', geometry), ('RUNS', results), ('CHECKS', regression)]:
        stream = io.StringIO(newline='')
        if rows:
            writer = csv.DictWriter(stream, fieldnames=rows[0].keys(), lineterminator='\n')
            writer.writeheader()
            writer.writerows(rows)
        yield title + '.csv', stream.getvalue()
    yield 'gallery.js', 'const evidence = ' + json.dumps(gallery, sort_keys=True) + ';\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    parser.add_argument('--collect', type=Path)
    parser.add_argument('--gui-root', type=Path)
    parser.add_argument('--arms', nargs='+')
    opts = parser.parse_args()
    target = opts.target.resolve()
    if opts.collect:
        if not opts.gui_root or not opts.arms:
            parser.error('supply --gui-root ROOT --arms ARM [ARM ...]')
        for path in (target, opts.gui_root.resolve(), opts.collect.resolve()):
            if '.workspace' not in path.parts:
                parser.error('use private .workspace paths')
        target.mkdir(mode=0o700)
        collect(opts.collect, target, opts.arms, opts.gui_root)
        for filename in ['report.py', 'index.html']:
            shutil.copyfile(Path(__file__).with_name(filename), target / filename)
    for filename, body in summarize(target):
        path = target / filename
        if opts.collect:
            path.write_text(body)
        elif path.read_bytes() != body.encode():
            raise SystemExit('Mismatch in ' + filename)
        print(filename, 'verified' if not opts.collect else 'written')


if __name__ == '__main__':
    main()
