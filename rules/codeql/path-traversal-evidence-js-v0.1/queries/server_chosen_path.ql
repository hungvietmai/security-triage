/**
 * @name Path proven chosen by the server (CWE-22 evidence js-0.1)
 * @description A path `js/path-injection` reports whose whole value is proven built only from
 *              constants, numbers, places the server or its operator choose, random names and the
 *              location a proven multer storage gave an upload, and whose every reported source is
 *              an uploaded file. Evidence for the adjudication step, never an alert.
 * @kind problem
 * @problem.severity recommendation
 * @id st/cwe-22-js/server-chosen-path
 */

import javascript
import PathConstruction

from DataFlow::Node sink
where PathConstruction::isProven(sink)
select sink,
  "This path is built only from values the server chooses; multer configurations: " +
    PathConstruction::configurations() + "."
