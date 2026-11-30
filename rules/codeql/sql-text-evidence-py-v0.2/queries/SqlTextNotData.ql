/**
 * @name SQL text built without data
 * @description A text-building expression around a string that reads like SQL, where every value put
 *              into the text is a literal, a name with proven definitions, a bounded source-call result, a number or placeholder
 *              text, and the text goes straight into a call or into one local name that only holds such
 *              text and is only handed to calls.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-89-py/sql-text-not-data
 */

import python
import SqlText

from SqlText text
where provenText(text)
select text, "No value put into this text is data, and the text only goes to calls."
