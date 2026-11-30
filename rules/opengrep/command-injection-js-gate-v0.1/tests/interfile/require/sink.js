const { exec } = require('node:child_process');
function run(command) {
  // ruleid: st-og-js-exported-param-cmd, st-og-js-argv-cmd
  exec(command);
}
module.exports = { run };
