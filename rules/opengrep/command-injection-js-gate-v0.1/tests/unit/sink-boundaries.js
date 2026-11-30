const cp = require('child_process');
const { spawn: launch, spawnSync: launchSync, execFile: file, execFileSync: fileSync } = require('node:child_process');
const command = process.argv[2];
// ruleid: st-og-js-argv-cmd
launch(command, [], { shell: true });
// ruleid: st-og-js-argv-cmd
launchSync('printf', [command], { shell: true });
// ruleid: st-og-js-argv-cmd
file('printf', [command], { shell: true }, () => {});
// ruleid: st-og-js-argv-cmd
fileSync(command, [], { shell: true });
// ruleid: st-og-js-argv-cmd
require('child_process').spawn('printf', [command], { shell: true });
const options = { shell: '/bin/sh' };
// ruleid: st-og-js-argv-cmd
launch(command, [], options);
// ruleid: st-og-js-argv-cmd
fileSync('printf', [command], options);
// Non-command options and callbacks are not command arguments.
// ok: st-og-js-argv-cmd
cp.exec('echo constant', { cwd: command });
// ok: st-og-js-argv-cmd
cp.spawn('printf', ['constant'], { shell: true, cwd: command });
// ok: st-og-js-argv-cmd
cp.execFile('printf', ['constant'], { shell: false, cwd: command });
// ok: st-og-js-argv-cmd
file(command, []);
// ok: st-og-js-argv-cmd
launchSync('printf', [command], { shell: false });
// ok: st-og-js-argv-cmd
require('child_process').execFile(command, [], { shell: false });
