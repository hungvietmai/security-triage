/**
 * @name SQL execution call examined
 * @description Development structural evidence for named SQL execution calls and their SQL arguments.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-89-py/sql-call-examined
 */

import python
import SqlText

from SqlCall call
select call, "Execution call examined."
