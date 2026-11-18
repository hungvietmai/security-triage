// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Ordinary code that touches built-ins without replacing anything the proof relies on. None of
// these lines may make the pack give up, so the literal command below must stay proven. Analyzed
// in a database of its own.
const { exec } = require('child_process');

process.exitCode = 1;
process.title = 'tool';
process.env.DEBUG = '1';
global.appName = 'tool';
globalThis.counter = 0;
Object.defineProperty(exports, '__esModule', { value: true });
Object.assign(module.exports, { version: '1.0.0' });
const root = Function('return this')();
root.appConfig = {};
String.prototype.startsWithAny = function () { return false; };

exec('uname -a'); // proven
