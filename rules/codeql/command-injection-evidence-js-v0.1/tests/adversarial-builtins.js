// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Cases from an adversarial review that replace a built-in the proof relies on. Once any code
// in a database does that, nothing in it is proven, so even the literal command on the first
// line must be kept. Analyzed in a database of its own.
const { exec } = require('child_process');

exec('uname -a'); // kept

(function () {
  globalThis.parseInt = function () { return process.argv[2]; }; // trips
  exec('echo ' + parseInt('1', 10)); // kept
})();

(function () {
  Math.floor = function () { return process.argv[2]; }; // trips
  exec('echo ' + Math.floor(1)); // kept
})();

(function () {
  Object.defineProperty(process, 'pid', { configurable: true, get: function () { return process.argv[2]; } }); // trips
  exec('echo ' + process.pid); // kept
})();

(function () {
  globalThis.String = function () { return process.argv[2]; }; // trips
  exec('echo ' + String(1)); // kept
})();

(function () {
  String.prototype.toLowerCase = function () { return process.argv[2]; }; // trips
  exec('echo ' + 'SAFE'.toLowerCase()); // kept
})();

(function () {
  Number.prototype.toString = function () { return process.argv[2]; }; // trips
  exec('echo ' + (1).toString()); // kept
})();

(function () {
  Array.prototype.join = function () { return process.argv[2]; }; // trips
  exec('echo ' + [1].join(' ')); // kept
})();

(function () {
  Array.prototype.map = function () { return [process.argv[2]]; }; // trips
  const values = [1].map(function () { return 1; });
  exec('echo ' + values.join(' ')); // kept
})();

(function () {
  Array.prototype[0] = process.argv[2]; // trips
  exec('echo ' + [,].join(' ')); // kept
})();

(function () {
  Object.defineProperty(Array, Symbol.species, { configurable: true, value: function () { return [0, process.argv[2]]; } }); // trips
  const values = [1].map(function () { return 1; });
  exec('echo ' + values.join(' ')); // kept
})();
