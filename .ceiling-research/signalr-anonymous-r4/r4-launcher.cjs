const fs = require('node:fs');
const path = require('node:path');

const sourcePath = path.join(__dirname, 'r4-parent.cjs');
const runtimePath = path.join(__dirname, 'r4-parent-runtime.cjs');
const source = fs.readFileSync(sourcePath, 'utf8');
const patched = source.replace("waitUntil: 'networkidle'", "waitUntil: 'domcontentloaded'");
if (patched === source) throw new Error('Expected navigation predicate was not found');
fs.writeFileSync(runtimePath, patched);
require(runtimePath);
