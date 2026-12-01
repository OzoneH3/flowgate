const fs = require('node:fs');
const path = require('node:path');

// AF_UNIX limits the pathname supplied to bind/connect, even on filesystems
// that support longer absolute paths. npm runs these fixtures in electron/.
function socketDirectory() {
  const workspace = path.resolve(__dirname, '../../.workspace');
  fs.mkdirSync(workspace, { recursive: true });
  const relative = path.relative(process.cwd(), workspace);
  return fs.mkdtempSync(path.join(relative, 'socket-'));
}

module.exports = { socketDirectory };
