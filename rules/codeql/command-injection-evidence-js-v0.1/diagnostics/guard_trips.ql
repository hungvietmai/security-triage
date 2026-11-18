/**
 * @name Why the CWE-78 JavaScript evidence pack js-0.1 proves nothing in a database or file
 * @description Diagnostic, never evidence: each place that makes the pack give up, for the whole
 *              database (a built-in may be replaced) or for one file (direct eval, with).
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-78-js/guard-trip
 */

import javascript
import CommandConstruction

from DataFlow::Node n, string why
where CommandConstruction::guardTrip(n, why)
select n, why
