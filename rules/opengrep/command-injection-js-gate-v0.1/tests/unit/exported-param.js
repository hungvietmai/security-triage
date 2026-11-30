const cp = require('child_process');
const { quote } = require('shell-quote');
function decorate(value) { return 'echo ' + value; }
module.exports = function (command) {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(decorate(command));
  // ruleid: st-og-js-exported-param-cmd
  cp.spawn('printf', [command], { shell: true });
  // ok: st-og-js-exported-param-cmd
  cp.exec('echo constant');
  // ok: st-og-js-exported-param-cmd
  cp.exec(quote([command]));
  // ok: st-og-js-exported-param-cmd
  cp.spawn('printf', [command]);
};
function objectMember(command) {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
}
module.exports = { objectMember };
exports.arrow = (command) => {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
};
module.exports.named = function (command) {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
};
function referenced(command) {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
}
exports.reference = referenced;
module.exports.inline = {
  method(command) {
    // ruleid: st-og-js-exported-param-cmd
    cp.exec(command);
  }
};
module.exports = class Runner {
  run(command) {
    // ruleid: st-og-js-exported-param-cmd
    cp.exec(command);
  }
};
function privateOnly(command) {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
}
privateOnly('echo constant');
