#!/usr/bin/python3
"""Local root recovery, independent of API, GUI, network and sudoers."""
import json, os, pathlib, shutil, stat, subprocess, tempfile


def fsync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def protection_intent(path, *, preserve=False):
    """Match the daemon's exact two-field format before replacing durable intent."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f'Non-regular protection intent preserved at {path}. Inspect locally before recovery.')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as current:
        opened = os.fstat(current.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise RuntimeError('Protection intent changed during open')
        data = current.read(4097)
        if len(data) <= 4096 and opened.st_uid == os.geteuid() and not opened.st_mode & 0o022:
            try:
                # Reject duplicate fields, aliases, boolean schema and non-UTF8 input.
                pairs = json.loads(data.decode('utf-8'), object_pairs_hook=tuple)
                if isinstance(pairs, tuple) and len(pairs) == 2:
                    obj = dict(pairs)
                    if (type(obj.get('schema')) is int and obj['schema'] == 1
                            and obj.get('mode') in ('monitoring', 'incoming', 'both')):
                        return obj['mode']
            except (ValueError, RecursionError):
                pass
        if not preserve:
            raise RuntimeError('Invalid protection intent. Use explicit local recovery.')
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='protection.saved-', delete=False) as saved:
            saved.write(data)
            shutil.copyfileobj(current, saved)
            saved.flush()
            os.fsync(saved.fileno())
        fsync_dir(path.parent)
        print(f'Preserved damaged protection intent at {saved.name}')
        return None



if os.geteuid()!=0:raise SystemExit('Run as root from a local terminal')
root=pathlib.Path('/usr/local/lib/flowgate/current').resolve(strict=True)
# Persist intentional monitoring before stopping; no newer policy file is replaced.
path=pathlib.Path('/var/lib/flowgate/protection.json')
parent = path.parent.lstat()
if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o022:
    raise SystemExit('Unsafe protection directory')
protection_intent(path, preserve=True)
fd,name=tempfile.mkstemp(prefix='.recovery-',dir=path.parent)
with os.fdopen(fd,'w')as f:json.dump({'schema':1,'mode':'monitoring'},f);f.flush();os.fsync(f.fileno())
os.replace(name,path)
fsync_dir(path.parent)
subprocess.run(['systemctl','stop','flowgate.service'],check=True)
subprocess.run([str(root/'flowgate'),'protection-recover','--state','/run/flowgate-enforcement'],check=True)
subprocess.run(['systemctl','reset-failed','flowgate.service','flowgate-guard.service'],check=True)
subprocess.run(['systemctl','start','flowgate-guard.service','flowgate.service'],check=True)
print('Monitoring restored. Stored rules preserved, FlowGate interception removed; UDP restoration is independent. Inspect flowgate-control status.')
