/**
 * @name SQL text expression examined
 * @description Every text-building expression around a string that reads like SQL. It is the control
 *              of the evidence query: a place this query does not report was not examined.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-89-py/sql-text-examined
 */

import python
import SqlText

from SqlText text
select text, "Text-building expression examined."
