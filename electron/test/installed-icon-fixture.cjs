// Display metadata for a synthetic, installed native executable. Never run the executable.
const fs = require('node:fs');
const path = require('node:path');

function installIconFixture(root, executable = path.join(root, 'fixture-browser')) {
  if (!fs.existsSync(executable))
    fs.writeFileSync(executable, '', { mode: 0o755 });
  const share = path.join(root, 'share');
  const applications = path.join(share, 'applications');
  const pixmaps = path.join(share, 'pixmaps');
  fs.mkdirSync(applications, { recursive: true });
  fs.mkdirSync(pixmaps, { recursive: true });
  fs.writeFileSync(path.join(applications, 'fixture-browser.desktop'), [
    '[Desktop Entry]', 'Type=Application', 'Name=Fixture Browser',
    'Exec="' + executable + '" %u', 'Icon=fixture-browser', '',
  ].join('\n'));
  fs.writeFileSync(path.join(pixmaps, 'fixture-browser.svg'),
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16"/></svg>');
  return { executable, share };
}
module.exports = { installIconFixture };
