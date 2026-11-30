// Synthetic TypeScript imports/aliases and sanitizer bindings.
import * as cp from 'node:child_process';
import childProcess from 'child_process';
import { exec, exec as run, spawn as launch, execFileSync as fileRun } from 'node:child_process';
import { promisify as toPromise } from 'node:util';
import { quote as shellQuote } from 'shell-quote';
import shellEscape from 'shell-escape';
import * as quoting from 'shell-quote';
import shell from 'shelljs';
import { exec as shellRun } from 'shelljs';
const asyncRun = toPromise(exec);
const asyncAlias = toPromise(run);
const command: string = process.argv[2];
// ruleid: st-og-js-argv-cmd
cp.exec(command);
// ruleid: st-og-js-argv-cmd
childProcess.execSync(command);
// ruleid: st-og-js-argv-cmd
run(command);
// ruleid: st-og-js-argv-cmd
asyncRun(command);
// ruleid: st-og-js-argv-cmd
asyncAlias(command);
// ruleid: st-og-js-argv-cmd
launch('printf', [command], { shell: true });
// ruleid: st-og-js-argv-cmd
fileRun(command, [], { shell: true });
// ruleid: st-og-js-argv-cmd
shell.exec(command);
// ruleid: st-og-js-argv-cmd
shellRun(command);
// ok: st-og-js-argv-cmd
run(shellQuote([command]));
// ok: st-og-js-argv-cmd
run(quoting.quote([command]));
// ok: st-og-js-argv-cmd
run(shellEscape([command]));
// ok: st-og-js-argv-cmd
launch('printf', [command]);
