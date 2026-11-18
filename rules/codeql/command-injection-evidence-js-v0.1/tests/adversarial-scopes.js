// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Cases from an adversarial review that use a direct eval or a with statement. An eval can
// replace any built-in and a file with either has no static scopes, so nothing here is proven,
// not even the literal command below. Analyzed in a database of its own.
const { exec } = require('child_process');

exec('uname -a'); // kept

// A direct eval in a nested function rewrites a parameter.
(function () {
  function run(command) {
    (function rewrite() { eval('command = process.argv[2]'); })(); // trips
    exec(command); // kept
  }
  run('echo safe');
})();

// A with statement changes what a name refers to.
(function () {
  function run(command) {
    with ({ command: process.argv[2] }) { // trips
      exec(command); // kept
    }
  }
  run('echo safe');
})();
