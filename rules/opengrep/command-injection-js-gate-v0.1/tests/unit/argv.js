// Synthetic only. Parse/scan this fixture; never execute it.
const cp = require('node:child_process');
const { exec: renamedExec, execSync, spawn, spawnSync, execFile, execFileSync } = require('child_process');
const directExec = require('node:child_process').exec;
const { promisify } = require('node:util');
const util = require('util');
const execAsync = promisify(renamedExec);
const namespaceAsync = util.promisify(cp.exec);
const inlineAsync = util.promisify(require('child_process').exec);
const shell = require('shelljs');
const quote = require('shell-quote').quote;
const shellQuote = require('shell-quote');
const escape = require('shell-escape');
const command = process.argv[2];
// ruleid: st-og-js-argv-cmd
cp.exec(command);
// ruleid: st-og-js-argv-cmd
renamedExec(command);
// ruleid: st-og-js-argv-cmd
execSync(command);
// ruleid: st-og-js-argv-cmd
directExec(command);
// ruleid: st-og-js-argv-cmd
require('node:child_process').execSync(command);
// ruleid: st-og-js-argv-cmd
execAsync(command);
// ruleid: st-og-js-argv-cmd
namespaceAsync(command);
// ruleid: st-og-js-argv-cmd
inlineAsync(command);
// ruleid: st-og-js-argv-cmd
shell.exec(command);
// ruleid: st-og-js-argv-cmd
require('shelljs').exec(command);
// ruleid: st-og-js-argv-cmd
cp.spawn(command, [], { shell: true });
// ruleid: st-og-js-argv-cmd
spawn('printf', [command], { shell: true });
// ruleid: st-og-js-argv-cmd
spawnSync(command, { shell: '/bin/sh' });
// ruleid: st-og-js-argv-cmd
execFile(command, [], { shell: true }, () => {});
// ruleid: st-og-js-argv-cmd
execFileSync('printf', [command], { shell: '/bin/bash' });
const options = { shell: true };
// ruleid: st-og-js-argv-cmd
cp.spawnSync('printf', [command], options);
// ruleid: st-og-js-argv-cmd
cp.execFile(command, options, () => {});
function buildCommand(value) { return 'echo ' + value; }
// ruleid: st-og-js-argv-cmd
cp.exec(buildCommand(command));
// JSON.stringify must preserve taint.
// ruleid: st-og-js-argv-cmd
cp.exec(JSON.stringify(command));
// ok: st-og-js-argv-cmd
cp.exec('echo constant');
// ok: st-og-js-argv-cmd
cp.exec(quote([command]));
// ok: st-og-js-argv-cmd
cp.exec(shellQuote.quote([command]));
// ok: st-og-js-argv-cmd
cp.exec(escape([command]));
// Sanitization must not cleanse another occurrence of the same variable.
quote([command]);
// ruleid: st-og-js-argv-cmd
cp.exec(command);
// ok: st-og-js-argv-cmd
spawn('printf', [command]);
// ok: st-og-js-argv-cmd
cp.spawn(command, [], { shell: false });
// ok: st-og-js-argv-cmd
cp.execFileSync('printf', [command], { shell: '' });
// ok: st-og-js-argv-cmd
cp.spawn(command, [], { shell: 0 });
// ok: st-og-js-argv-cmd
cp.spawn(command, [], { shell: null });
const noShell = { shell: false };
// ok: st-og-js-argv-cmd
cp.spawn(command, [], noShell);
// An unrelated API named exec is not a command sink.
const fake = { exec(value) { return value; } };
// ok: st-og-js-argv-cmd
fake.exec(command);

// Fix round 3: shell command construction.
{
  const x = process.argv[2];
  // ruleid: st-og-js-argv-cmd
  cp.exec(`git log ${x}`);
  // ruleid: st-og-js-argv-cmd
  cp.execSync('rm -rf ' + x);
  // ruleid: st-og-js-argv-cmd
  cp.spawn(`tar ${x}`, { shell: true });
  let builtCommand = 'git log ';
  builtCommand += x;
  // ruleid: st-og-js-argv-cmd
  cp.exec(builtCommand);
  // ok: st-og-js-argv-cmd
  cp.exec(`git log ${'--oneline'}`);
}
