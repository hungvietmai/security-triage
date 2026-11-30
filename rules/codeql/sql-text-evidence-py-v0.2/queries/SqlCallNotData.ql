/**
 * @name SQL execution call with proven text
 * @description Development structural evidence for named SQL execution calls and their SQL arguments.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-89-py/sql-call-not-data
 */

import python
import SqlText

from SqlCall call
where provenSqlCall(call)
select call, "SQL argument is proven text and stays within the visible call boundary."
