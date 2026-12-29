#!/usr/bin/env python3
"""Audit settled actions on a short virtual display separately from reveal success."""
import json
from pathlib import Path
import sys
from report import log_rows, stamp


def recount(events, native):
    cards = [e for e in events if e['kind'] == 'card']
    views = [e for e in events if e['kind'] == 'short']
    tabs = [e for e in events if e['kind'] == 'short-tabs']
    assert len(cards) == len(views) == 10 and len(tabs) == 4
    assert [t['duration'] for t in tabs] == ['once', '60', 'session', 'remember']
    assert not [e for e in events if e['kind'] in ('write', 'error')]
    assert all(t['id'] in t['seen'] and (not t['field'] or t['field'] in t['seen']) for t in tabs)
    # A compositor title can change during reuse. Require one shell and replay
    # every native state up to each sample, including minimize and geometry.
    ids = {e['id'] for e in native if 'connection permission' in e['title']}
    assert len(ids) == 1
    shell = [e for e in native if e['id'] in ids]
    assert all(a['at'] <= b['at'] for a, b in zip(shell, shell[1:]))
    positions = set()
    rectangles = set()
    for c, v in zip(cards, views):
        assert c['native']['visible'] and not c['native']['minimized']
        assert c['duration'] == v['duration'] and c['size'] == v['viewport']
        assert v['scale'] == 2 and v['viewport'][0] >= 311 and 186 <= v['viewport'][1] <= 225
        assert stamp(c) <= stamp(v)
        seen = [e for e in shell if e['at'] <= stamp(c)]
        assert seen and not seen[-1]['minimized']
        assert not any(e['minimized'] for e in shell if stamp(c) < e['at'] <= stamp(v))
        rect = tuple(seen[-1]['rect'])
        x, y, w, h = rect
        assert x >= 0 and y >= 0 and w > 0 and h > 0 and x + w <= 960 and y + h <= 540
        rectangles.add(rect)
        for key in ('allow', 'block', 'selector'):
            assert v[key]['hit'] and v[key]['visible']
        if v['label'].endswith('-field'):
            assert v['focus'] == v['field']['key'] and v['field']['hit'] and v['field']['visible']
        positions.add((v['allow']['y'], v['block']['y'], v['selector']['y']))
    assert len(rectangles) == len(positions) == 1
    return dict(sample_count=len(views), rect=rectangles.pop(), allow_block_duration_y=positions.pop(),
                scroll_range_px=max(scroll[1] for v in views for scroll in v['scroll']),
                directions={v['duration']: v['seen'] for v in tabs})


def verify(directory):
    events = log_rows(directory / 'events.jsonl')
    cases = log_rows(directory / 'cases.jsonl')
    assert len(cases) == 1 and cases[0]['case'] == 'scope-short' and cases[0]['result'] == 'PASS'
    assert (directory / 'campaign.log').read_text().rstrip().endswith('done')
    log = (directory / 'kwin.log').read_text()
    native = [json.loads(row.split('POPUP_AUDIT ', 1)[1])
              for row in log.splitlines() if 'POPUP_AUDIT {' in row]
    revision = json.loads((directory / 'source.json').read_text())['source']
    return dict(source=revision, confirmed='FLOWGATE_PROMPT_CONFIRMED' in log,
                unconfirmed='FLOWGATE_PROMPT_UNCONFIRMED' in log,
                resized='FLOWGATE_PROMPT_RESIZED' in log, **recount(events, native))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    print(json.dumps(verify(Path(sys.argv[1])), sort_keys=True))
