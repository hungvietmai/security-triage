// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Cases from a second adversarial review round, without any built-in replacement. Every one must
// be kept; the first call shows that this database is not excluded as a whole. Analyzed in a
// database of its own.
const { exec } = require('child_process');

exec('uname -a'); // proven

// toString with a radix writes letters: the number can spell a shell word.
(function () {
  exec((+process.argv[2]).toString(36) + ' true; then printf ADVERSARIAL; fi'); // kept
})();

// An own map method on the array instance replaces the built-in one.
(function () {
  const values = [1];
  values.map = function () { return [process.argv[2]]; };
  const result = values.map(function () { return 1; });
  exec('echo ' + result.join(' ')); // kept
})();

// An own forEach method on the array instance controls the callback's arguments.
(function () {
  const values = [1];
  values.forEach = function (callback) { callback(1, process.argv[2]); };
  values.forEach(function (value, index) {
    exec('echo ' + index); // kept
  });
})();

// An own constructor with Symbol.species decides what map returns.
(function () {
  const values = [1];
  values.constructor = { [Symbol.species]: function () { return [0, process.argv[2]]; } };
  const result = values.map(function () { return 1; });
  exec('echo ' + result.join(' ')); // kept
})();

// A rest parameter in a forEach callback gets the array itself.
(function () {
  const values = [1];
  values.forEach(function (value, ...rest) { rest[1][0] = process.argv[2]; });
  exec('echo ' + values.join(' ')); // kept
})();

// A bound callback is not a function literal the pack can read.
(function () {
  const values = [1];
  values.forEach((function (value, index, original) { original[0] = process.argv[2]; }).bind(null));
  exec('echo ' + values.join(' ')); // kept
})();

// An alias of the array changed from a nested function.
(function () {
  const values = [1];
  const alias = values;
  function change() { alias[0] = process.argv[2]; }
  change();
  exec('echo ' + values.join(' ')); // kept
})();

// A parameter whose default is an array: callers can pass any array.
(function () {
  function run(values = [1]) {
    exec('echo ' + values.join(' ')); // kept
  }
  run([process.argv[2]]);
})();
