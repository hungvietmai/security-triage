"""Import aliases and receiver identity must survive call resolution."""

import wrappers
from wrappers import Cmd, Safe, Shell, run as imported_run

outside = input()
imported_run(outside)  # expect: wrapper; function=run; sinks=call
wrappers.run(outside)  # expect: wrapper; function=run; sinks=call
imported_run("echo fixed")  # no-alert
wrappers.safe_run(outside)  # no-alert
runner = Cmd()
runner.run(outside)  # expect: wrapper; function=run; sinks=system
runner.run(cmd=outside)  # expect: wrapper; function=run; sinks=system
runner.run("echo fixed")  # no-alert
Cmd.run(runner, outside)  # expect: wrapper; function=run; sinks=system
Cmd.onetime_shell(outside)  # expect: wrapper; function=onetime_shell; sinks=check_output
Cmd.onetime_shell("echo fixed")  # no-alert
Cmd.class_shell(outside)  # expect: wrapper; function=class_shell; sinks=system
Cmd.class_shell("echo fixed")  # no-alert
runner.run_args(outside)  # expect: wrapper; function=run_args; sinks=run
runner.run_args("echo fixed")  # no-alert
safe = Safe()
safe.run(outside)  # no-alert
alias = imported_run
alias(outside)  # expect: wrapper; function=run; sinks=call
Shell(outside)  # expect: wrapper; function=Shell.__init__; sinks=system
Shell("echo fixed")  # no-alert
Cmd.run(*[runner, outside])  # expect: wrapper; function=Cmd.run; sinks=system
Cmd.run(*[runner, "echo fixed"])  # no-alert
