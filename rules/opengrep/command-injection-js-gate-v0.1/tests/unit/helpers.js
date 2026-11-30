// Actual source-to-helper-to-sink flows; helpers are private and have no sources.
const cp = require('child_process');
function argvHelper(command) {
  // ruleid: st-og-js-argv-cmd
  cp.exec(command);
}
argvHelper(process.argv[2]);
function httpHelper(command) {
  // ruleid: st-og-js-http-cmd
  cp.exec(command);
}
app.get('/helper', (req, res) => { httpHelper(req.query.command); });
function mcpHelper(command) {
  // ruleid: st-og-js-mcp-cmd
  cp.exec(command);
}
server.registerTool('helper', {}, async (args) => { mcpHelper(args.command); });
function exportedHelper(command) {
  // ruleid: st-og-js-exported-param-cmd
  cp.exec(command);
}
module.exports = function (command) { exportedHelper(command); };
