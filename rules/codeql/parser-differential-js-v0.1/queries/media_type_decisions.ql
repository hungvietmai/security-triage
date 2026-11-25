/**
 * @name Decision on the request Content-Type (diagnostic)
 * @description Every gate and reader that the parser-differential pack recognises, with the description
 *              of its condition. Diagnostic only: the scan worker does not run it.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-1471-js/media-type-decision
 */

import javascript
import MediaTypeDecision

from MediaTypeDecision d
select d.getCondition(),
  "role=" + d.getRole() + "; media=" + concat(string m | m = d.getAMediaType() | m, ",") + "; condition=" +
    d.getCondition_() + "; read at $@.", d.getRead(), "this read"
