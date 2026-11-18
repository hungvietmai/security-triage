/**
 * @name Shell command call examined by the CWE-78 JavaScript evidence pack js-0.1 (control)
 * @description Every `child_process.exec` or `execSync` call this pack understands. The evidence
 *              query is compared with this one: a call it does not report cannot be proven.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-78-js/shell-call
 */

import javascript
import CommandConstruction

from CommandConstruction::ShellStringCall call
select call, "Shell command call examined by the evidence query."
