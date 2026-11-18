/**
 * @name Shell command line built only from constants and numbers (CWE-78 evidence js-0.1)
 * @description A `child_process.exec` or `execSync` call whose whole command line is proven to
 *              be made of compile-time constants and numbers, so no input can add shell syntax
 *              to it. Evidence for the adjudication step, never an alert.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-78-js/constant-or-numeric
 */

import javascript
import CommandConstruction

from CommandConstruction::ShellStringCall call
where CommandConstruction::isProven(call)
select call, "The command line of this call is built only from constants and numbers."
