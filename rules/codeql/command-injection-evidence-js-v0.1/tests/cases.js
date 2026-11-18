// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1. Never executed.
// Every shell call carries `// proven` (the evidence query must report it) or `// kept` (it must
// not). The control query must report every marked call and nothing else.
const cp = require('child_process');
const { exec, execSync } = require('child_process');
const async = require('async');
const util = require('util');
const execAsync = util.promisify(cp.exec);

// Constants.
function proven_literal() { exec('ls -l'); } // proven
function proven_const_variable() { const cmd = 'ls -l'; exec(cmd); } // proven
function proven_concatenation() { const a = 'git '; const b = 'status'; exec(a + b); } // proven
function proven_template_without_placeholder() { execSync(`uname -a`); } // proven
function proven_one_of_two_literals(flag) { let cmd; if (flag) { cmd = 'ipconfig'; } else { cmd = 'ifconfig'; } exec(cmd); } // proven
function proven_ternary_of_constants(flag) { exec(flag ? 'ipconfig' : 'ifconfig'); } // proven
function proven_namespace_call() { cp.exec('whoami', function () {}); } // proven
function proven_promisified() { return execAsync('git status'); } // proven
function kept_promisified(name) { return execAsync('ls ' + name); } // kept

// Numbers.
function proven_unary_plus(input) { exec('kill ' + +input); } // proven
function proven_parse_int(input) { exec('kill -9 ' + parseInt(input, 10)); } // proven
function proven_number_call(input) { exec(`kill ${Number(input)}`); } // proven
function proven_math(input) { exec('sleep ' + Math.floor(input)); } // proven
function proven_subtraction(input) { exec('sleep ' + (input - 0)); } // proven
function proven_process_pid() { exec('kill ' + process.pid); } // proven
function kept_spawned_pid() { const child = cp.spawn('sleep', ['10']); exec('kill ' + child.pid); } // kept
function proven_join_of_numbers() { const ids = [1, 2, 3]; exec('kill ' + ids.join(' ')); } // proven
function proven_index_parameter() { ['a', 'b'].forEach(function (name, index) { exec('echo ' + index); }); } // proven

// Numbers carried through array methods and callbacks (the form of the development case).
function proven_numbers_from_map(stdout) {
  const pids = String(stdout).split('\n').map(function (line) { return +line.split(/\s+/)[1]; }).filter(Boolean);
  pids.forEach(function (pid) { exec('kill ' + pid); }); // proven
}
function proven_numbers_through_async_each(stdout) {
  const lines = String(stdout).split('\n');
  const pids = lines.map(function (line) { const blocks = line.split(/\s+/); if (blocks[1] && +blocks[1]) { return +blocks[1]; } return null; });
  async.each(pids, function (pid, next) {
    cp.exec('kill ' + pid, next); // proven
  });
}

// A local wrapper whose every caller passes a constant.
function runLocal(cmd) { exec(cmd); } // proven
runLocal('git status');
runLocal('git log -1');
function runInPromise(cmd) {
  return new Promise(function (resolve) {
    exec(cmd, resolve); // proven
  });
}
runInPromise('git rev-parse HEAD');

// Near misses: the command may hold input.
function kept_parameter(name) { exec('ls ' + name); } // kept
function kept_template_placeholder(name) { exec(`ls ${name}`); } // kept
function kept_reassigned(input) { let cmd = 'ls'; cmd = input; exec(cmd); } // kept
function kept_conditionally_reassigned(input, flag) { let cmd = 'ls'; if (flag) { cmd = input; } exec(cmd); } // kept
function kept_argv() { const cmd = process.argv[2]; exec(cmd); } // kept
function kept_call_result() { const cmd = build(); exec(cmd); } // kept
function kept_property(options) { exec(options.command); } // kept
function kept_object_field() { const o = { c: 'ls' }; o.c = read(); exec(o.c); } // kept
function kept_plus_or(input) { exec('kill ' + (+input || input)); } // kept
function kept_or_default(input) { exec(input || 'ls'); } // kept
function kept_nullish_default(input) { exec(input ?? 'ls'); } // kept
function kept_ternary_input(input, flag) { exec(flag ? input : 'ls'); } // kept
function proven_number_or_zero(input) { exec('kill ' + ((+input) || 0)); } // proven
function kept_to_string_radix(input) { exec((+input).toString(36)); } // kept
function kept_empty_string_plus(input) { exec('kill ' + ('' + input)); } // kept
function kept_number_then_reassigned(input) { let pid = +input; pid = input; exec('kill ' + pid); } // kept
function kept_pid_of_parameter(child) { exec('kill ' + child.pid); } // kept
function kept_length_of_parameter(list) { exec('echo ' + list.length); } // kept
function kept_string_of_parameter(input) { exec(String(input)); } // kept
function kept_lower_case_of_parameter(input) { exec('ls ' + input.toLowerCase()); } // kept
function kept_pushed_array(input) { const ids = [1]; ids.push(input); exec('kill ' + ids.join(' ')); } // kept
function kept_array_passed_away() { const ids = [1]; fill(ids); exec('kill ' + ids.join(' ')); } // kept
function kept_array_index_write(input) { const ids = [1]; ids[0] = input; exec('kill ' + ids.join(' ')); } // kept
function kept_map_on_any_object(obj) { const ids = obj.map(function () { return 1; }); exec('kill ' + ids.join(' ')); } // kept
function kept_split_of_parameter(text) { const parts = text.split(' '); exec('echo ' + parts.join(' ')); } // kept
function kept_foreach_on_parameter(list) { list.forEach(function (item) { exec('echo ' + item); }); } // kept
function kept_destructured_default(options) { const { cmd = 'ls' } = options; exec(cmd); } // kept
function kept_default_parameter(cmd = 'ls') { exec(cmd); } // kept
async function kept_await(promise) { const cmd = await promise; exec(cmd); } // kept
function kept_closure_written_later(input) { let cmd = 'ls'; setTimeout(function () { cmd = input; }); exec(cmd); } // kept
function kept_loop(items) { let cmd = 'echo'; for (const item of items) { cmd = cmd + ' ' + item; } exec(cmd); } // kept
function kept_spread(args) { exec(...args); } // kept
function kept_arguments_object() { exec(arguments[0]); } // kept
let shared = 'ls';
function setShared(value) { shared = value; }
function kept_module_variable_changed_elsewhere() { exec(shared); } // kept
var hoisted = 'ls';
function kept_var_changed_in_closure(input) { function change() { hoisted = input; } change(); exec(hoisted); } // kept

// Wrappers that do not qualify as local.
function exportedWrapper(cmd) { exec(cmd); } // kept
exportedWrapper('ls');
module.exports.run = exportedWrapper;
function wrapperWithOneInputCaller(cmd) { exec(cmd); } // kept
wrapperWithOneInputCaller('ls');
wrapperWithOneInputCaller(process.argv[2]);
function wrapperWithSpreadCaller(cmd) { exec(cmd); } // kept
wrapperWithSpreadCaller(...process.argv);
function wrapperWithDefaultAndNoArgument(cmd = process.argv[2]) { exec(cmd); } // kept
wrapperWithDefaultAndNoArgument();
const assignedWrapper = function (cmd) { exec(cmd); }; // kept
assignedWrapper('ls');
setImmediate(assignedWrapper, process.argv[2]);

// Not shell-string calls: never reported by either query.
function spawn_arguments(file) { cp.spawn('tar', ['-xf', file]); }
function regex_exec(text) { /a/.exec(text); }
