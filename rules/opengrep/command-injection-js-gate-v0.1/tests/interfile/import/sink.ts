import { exec } from 'node:child_process';
export function run(command: string) {
  // ruleid: st-og-js-exported-param-cmd, st-og-js-http-cmd
  exec(command);
}
