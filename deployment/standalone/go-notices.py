"""Write Go dependency notices for the module versions linked into a daemon."""
import json
from pathlib import Path
import subprocess
import sys
import zipfile


def go(*args):
    return subprocess.check_output(['go', *map(str, args)], text=True)


def collect(binaries):
    # The tab-separated format is also available on the minimum Go version.
    version = go('env', 'GOVERSION').strip()
    dependencies = set()
    for binary in binaries:
        lines = go('version', '-m', binary).splitlines()
        built_with = lines[0].rsplit(': ', 1)[1]
        if version != built_with:
            raise ValueError(f'{binary} requires notices from toolchain {built_with}')
        for line in lines[1:]:
            fields = line.strip().split('\t')
            if fields[0] == '=>':
                raise ValueError('Review replacement module notices before packaging')
            if fields[0] == 'dep':
                _, name, release, checksum = fields
                dependencies.add((name, release, checksum))
    root = Path(go('env', 'GOROOT').strip())
    paths = [root / 'LICENSE', Path('/usr/share/licenses/go/LICENSE')]
    license_file = next((p for p in paths if p.is_file()), None)
    if not license_file:
        raise ValueError('Missing license for the Go toolchain')
    output = [f'Go runtime {version}', license_file.read_text()]
    if (root / 'PATENTS').is_file():
        output.extend(['PATENTS', (root / 'PATENTS').read_text()])

    for name, release, checksum in sorted(dependencies):
        module = f'{name}@{release}'
        source = json.loads(go('mod', 'download', '-json', module))
        if not checksum or source.get('Sum') != checksum:
            raise ValueError(f'{module} does not match the binary build information')
        with zipfile.ZipFile(source['Zip']) as archive:
            prefix = module + '/'
            notices = sorted(f for f in archive.namelist() if f.startswith(prefix)
                             and '/' not in f[len(prefix):]
                             and Path(f).stem.upper() in {'LICENSE', 'COPYING', 'NOTICE', 'PATENTS', 'COPYRIGHT'})
            if not any(Path(f).stem.upper() in {'LICENSE', 'COPYING'} for f in notices):
                raise ValueError(f'Missing module license for {module}')
            for f in notices:
                output.extend([f'{module}  {checksum}  {Path(f).name}', archive.read(f).decode()])
    return '\n\n'.join(output).rstrip() + '\n'


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit('Usage: go-notices.py OUTPUT BINARY [BINARY ...]')
    Path(sys.argv[1]).write_text(collect(sys.argv[2:]), encoding='utf-8')
