// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Cases from an adversarial review: code built to make the evidence query prove a command that
// input can still reach. Every one must be kept. The first call shows that this database is not
// excluded as a whole: it must still be proven. Analyzed in a database of its own.
const { exec } = require('child_process');
const cp = require('child_process');

exec('uname -a'); // proven

// A member of Math that is not a numeric function returns an object.
(function () {
  exec('echo ' + Math.constructor(process.argv[2])); // kept
})();

// A method named forEach on an object that is not an array controls its callback's arguments.
(function () {
  const collection = { forEach: function (callback) { callback(1, process.argv[2]); } };
  collection.forEach(function (value, index) {
    exec('echo ' + index); // kept
  });
})();

// A rest parameter in the index position collects the array as well.
(function () {
  [process.argv[2]].forEach(function (value, ...index) {
    exec('echo ' + index); // kept
  });
})();

// A separator object with Symbol.split decides what split returns.
(function () {
  const separator = { [Symbol.split]: function () { return [process.argv[2]]; } };
  const pieces = 'constant'.split(separator);
  exec('echo ' + pieces.join(' ')); // kept
})();

// forEach hands the callback the array itself, which it can change.
(function () {
  const values = [1];
  values.forEach(function (value, index, original) { original[0] = process.argv[2]; });
  exec('echo ' + values.join(' ')); // kept
})();

// The same through a variable captured by a nested function.
(function () {
  const values = [1];
  function change() { values[0] = process.argv[2]; }
  change();
  exec('echo ' + values.join(' ')); // kept
})();

// A named function expression calls itself under its own name.
(function () {
  const run = function again(command, recurse) {
    if (recurse) return again(process.argv[2], false);
    exec(command); // kept
  };
  run('echo safe', true);
})();

// The pid of a started process can be overwritten.
(function () {
  const child = cp.spawn(process.execPath, ['-e', '']);
  child.pid = process.argv[2];
  exec('echo ' + child.pid); // kept
})();

// An async callback makes map return promises, not its return values.
(function () {
  const values = [1].map(async function () { return 1; });
  exec('echo ' + values.join(' ')); // kept
})();

// An explicit undefined argument still takes the default value.
(function () {
  function run(command = process.argv[2]) {
    exec(command); // kept
  }
  run(void 0);
})();
