"""Write Go dependency notices for the module versions linked into a daemon."""
import json
from pathlib import Path
import subprocess
import sys
import zipfile


def go(*args):
    return subprocess.check_output(['go', *map(str, args)], text=True)


def collect(binary):
    # The tab-separated format is also available on the minimum Go version.
    lines = go('version', '-m', binary).splitlines()
    version = lines[0].rsplit(': ', 1)[1]
    if version != go('env', 'GOVERSION').strip():
        raise ValueError(f'The daemon requires notices from toolchain {version}')
    root = Path(go('env', 'GOROOT').strip())
    paths = [root / 'LICENSE', Path('/usr/share/licenses/go/LICENSE')]
    license_file = next((p for p in paths if p.is_file()), None)
    if not license_file:
        raise ValueError('Missing license for the Go toolchain')
    output = [f'Go runtime {version}', license_file.read_text()]
    if (root / 'PATENTS').is_file():
        output.extend(['PATENTS', (root / 'PATENTS').read_text()])

    for line in lines[1:]:
        fields = line.strip().split('\t')
        if fields[0] == '=>':
            raise ValueError('Review replacement module notices before packaging')
        if fields[0] != 'dep':
            continue
        _, name, release, checksum = fields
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
    Path(sys.argv[2]).write_text(collect(Path(sys.argv[1])), encoding='utf-8')
