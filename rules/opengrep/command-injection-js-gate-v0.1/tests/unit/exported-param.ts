import { exec } from 'node:child_process';
import escape from 'shell-escape';
export function named(command: string) {
  // ruleid: st-og-js-exported-param-cmd
  exec(command);
  // ruleid: st-og-js-exported-param-cmd
  exec(JSON.stringify(command));
  // ok: st-og-js-exported-param-cmd
  exec(escape([command]));
}
export default function (command: string) {
  // todoruleid: st-og-js-exported-param-cmd
  exec(command);
}
export const arrow = (command: string) => {
  // ruleid: st-og-js-exported-param-cmd
  exec(command);
};
export class Runner {
  run(command: string) {
    // ruleid: st-og-js-exported-param-cmd
    exec(command);
  }
  static start(command: string) {
    // ruleid: st-og-js-exported-param-cmd
    exec(command);
  }
}
class ExportedLater {
  run(command: string) {
    // todoruleid: st-og-js-exported-param-cmd
    exec(command);
  }
}
export { ExportedLater };

// Fix round 3: direct ESM function-expression exports and matching private shapes.
export const functionExpression = function (prefix: string, command: string) {
  // ruleid: st-og-js-exported-param-cmd
  exec(command);
};
export const asyncFunctionExpression = async function (prefix: string, command: string) {
  // ruleid: st-og-js-exported-param-cmd
  exec(command);
};
const privateFunctionExpression = function (prefix: string, command: string) {
  // ok: st-og-js-exported-param-cmd
  exec(command);
};
const privateAsyncFunctionExpression = async function (prefix: string, command: string) {
  // ok: st-og-js-exported-param-cmd
  exec(command);
};

import * as cp from 'node:child_process';
export function constructedCommand(input: string) {
  const x = input;
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(`git log ${x}`);
  // ruleid: st-og-js-exported-param-cmd
  cp.execSync('rm -rf ' + x);
  // ruleid: st-og-js-exported-param-cmd
  cp.spawn(`tar ${x}`, { shell: true });
  let builtCommand = 'git log ';
  builtCommand += x;
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(builtCommand);
  // ok: st-og-js-exported-param-cmd
  cp.exec(`git log ${'--oneline'}`);
}
