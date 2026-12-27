// Pure preflight for the opt-in Playwright test. No socket is opened here.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function owned(workspace, file, kind) {
  assert(file && path.isAbsolute(file), 'An absolute fixture path is required');
  const relative = path.relative(workspace, file);
  assert(
    relative &&
      relative !== '..' &&
      !relative.startsWith('..' + path.sep) &&
      !path.isAbsolute(relative),
    'Fixture must be inside this checkout’s private workspace',
  );
  assert.equal(fs.realpathSync(file), file, 'Fixture paths must be canonical');
  const st = fs.lstatSync(file);
  assert(
    st[kind]() && st.uid === process.getuid(),
    'Expected a user-owned fixture of the required type',
  );
  return st;
}

function endpoints(workspace, primary) {
  const a = owned(workspace, primary, 'isSocket');
  const b = owned(workspace, primary + '.monitor', 'isSocket');
  assert(a.dev !== b.dev || a.ino !== b.ino, 'Distinct primary and observer sockets required');
}

module.exports = { endpoints, owned };
