/**
 * @name Two steps interpret the same Content-Type value
 * @description A validation or security step (gate) decides on the request Content-Type value, and body
 *              readers of the same package decide on the same value and name a media type the gate names.
 *              If the gate does not recognise a value that a reader accepts, the check is skipped while the
 *              body is still read. One result per gate; the message lists every such reader.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision low
 * @id st/cwe-1471-js/interpretation-pair
 * @tags security
 *       external/cwe/cwe-1471
 *       external/cwe/cwe-436
 */

import javascript
import MediaTypeDecision

from MediaTypeDecision gate, int readers
where
  readers = strictcount(MediaTypeDecision r | interpretationPair(gate, r, _))
select gate.getCondition(),
  "This " + gate.getRole() + " and " + readers +
    " body reader(s) of the same package interpret the same request Content-Type value (gate read at $@). " +
    "Evidence: gate-role=" + gate.getRole() + "; gate=" + gate.getCondition_() + "; readers=" +
    concat(MediaTypeDecision r, string at |
      interpretationPair(gate, r, _) and
      at = r.getFile().getRelativePath() + ":" + r.getLocation().getStartLine()
    |
      at + "[" + concat(string m | interpretationPair(gate, r, m) | m, ",") + "]=" + r.getCondition_(), " | "
      order by at
    ), gate.getRead(), "this read"
