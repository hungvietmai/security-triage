// Synthetic test data for the rule pack command-injection-js-v0.1. Never executed.
// A line that ends with the marker "report" and a rule ID must be reported by exactly
// that rule; a line that ends with the marker "quiet" by no rule of the pack.
const cp = require('child_process');
const { exec, spawn, spawnSync, execFile, execFileSync } = require('child_process');
const { exec: pickedExec } = require('node:child_process');
const util = require('util');
const { promisify } = require('util');
const fs = require('fs');

const execAsync = promisify(exec);
const execAsyncUtil = util.promisify(exec);
const pickedAsync = promisify(pickedExec);
const inlineAsync = util.promisify(require('child_process').exec);
const namespaceAsync = promisify(cp.exec);
const readFileAsync = promisify(fs.readFile);

const shellOptions = { encoding: 'utf8', shell: true };
const plainOptions = { encoding: 'utf8' };
const noShellOptions = { shell: false };
const shellPathOptions = { shell: '/bin/bash', cwd: '.' };

async function promisifiedDestructured(name) { return execAsync(`npm view ${name} versions --json`); } // report st-js-promisified-exec
async function promisifiedUtil(command) { return execAsyncUtil(command); } // report st-js-promisified-exec
async function promisifiedRenamed(a) { return pickedAsync('git log ' + a); } // report st-js-promisified-exec
async function promisifiedInline(command) { return inlineAsync(command, { cwd: '.' }); } // report st-js-promisified-exec
async function promisifiedNamespace(command) { return namespaceAsync(command); } // report st-js-promisified-exec
async function promisifiedLiteral() { return execAsync('npm --version'); } // quiet
async function promisifiedOtherModule(path) { return readFileAsync(path); } // quiet

function shellInVariable(dir) { return spawnSync(`PKG_CONFIG_PATH="${dir}" pkg-config --modversion vips`, shellOptions); } // report st-js-spawn-shell-variable
function shellInVariableArgs(tool, args) { return spawn(tool, args, shellOptions); } // report st-js-spawn-shell-variable
function shellInVariableNamespace(tool) { return cp.spawnSync(tool + ' --version', shellPathOptions); } // report st-js-spawn-shell-variable
function shellInVariableLiteral() { return spawnSync('pkg-config --modversion vips', shellOptions); } // quiet
function noShellKey(tool) { return spawnSync(tool, plainOptions); } // quiet
function shellFalse(tool) { return spawnSync(tool, ['--version'], noShellOptions); } // quiet

function cmdShell(command, name) { return spawn('cmd', ['/c', `npm ${command} -g ${name} `], { cwd: '.' }); } // report st-js-spawn-cmd-shell
function cmdShellExe(target) { return cp.spawnSync('cmd.exe', ['/C', 'start', target]); } // report st-js-spawn-cmd-shell
function cmdShellLiteral() { return spawn('cmd', ['/c', 'ver']); } // quiet
function cmdShellLiterals() { return spawn('cmd', ['/c', 'npm', '--version']); } // quiet
function notAShell(file) { return spawn('tar', ['-xf', file]); } // quiet

function execFileCmd(execPath, args) { return execFileSync('cmd.exe', ['/c', execPath, ...args], { encoding: 'utf8' }); } // report st-js-execfile-shell
function execFileSh(script) { return execFile('sh', ['-c', script]); } // report st-js-execfile-shell
function execFileNamespace(script) { return cp.execFileSync('bash', ['-c', 'set -e; ' + script]); } // report st-js-execfile-shell
function execFileLiteral() { return execFileSync('sh', ['-c', 'uname -a']); } // quiet
function execFileNoShell(file) { return execFile('tar', ['-xf', file]); } // quiet
