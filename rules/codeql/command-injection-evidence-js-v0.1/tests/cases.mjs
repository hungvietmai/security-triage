// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1, ES module form. Never
// executed. Markers as in cases.js.
import { exec } from 'node:child_process';
import * as childProcess from 'child_process';

function moduleLiteral() { exec('ls -l'); } // proven
moduleLiteral();
childProcess.execSync('git status'); // proven

export function exportedRunner(cmd) { exec(cmd); } // kept
exportedRunner('ls');

function exportedLater(cmd) { childProcess.exec(cmd); } // kept
exportedLater('ls');
export { exportedLater };

function localRunner(cmd) { exec(cmd); } // proven
localRunner('uname -a');
