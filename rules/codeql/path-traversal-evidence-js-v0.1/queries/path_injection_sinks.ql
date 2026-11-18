/**
 * @name Path reported by js/path-injection, examined by the CWE-22 JavaScript evidence pack js-0.1 (control)
 * @description Every sink the standard `js/path-injection` query reports a flow to, at the same place.
 *              The evidence query is compared with this one: a sink it does not report cannot be
 *              proven. The related location is the call the path is an argument of: alerts in one
 *              call are kept or filtered together.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-22-js/reported-path
 */

import javascript
import PathConstruction

from DataFlow::Node sink, DataFlow::Node call
where call = PathConstruction::enclosingCall(sink)
select sink, "Path reported by js/path-injection, examined by the evidence query; it is in $@.", call,
  "this call"
