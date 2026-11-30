// Synthetic regression: this file has no exports and no modeled external input.
const cp = require('child_process');

function privateNamed(command) {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
}
async function privateAsync(command) {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
}
const privateAnonymous = function (command) {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
};
const privateAsyncAnonymous = async function (command) {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
};
const privateArrow = (command) => {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
};
const privateExpression = (command) =>
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
const privateAsyncArrow = async (command) => {
  // ok: st-og-js-exported-param-cmd
  cp.exec(command);
};

class PrivateRunner {
  run(command) {
    // ok: st-og-js-exported-param-cmd
    cp.exec(command);
  }
  static start(command) {
    // ok: st-og-js-exported-param-cmd
    cp.exec(command);
  }
  async later(command) {
    // ok: st-og-js-exported-param-cmd
    cp.exec(command);
  }
}

// Callback parameters alone must not become exported-parameter sources.
app.get('/private', (req, res) => {
  // ok: st-og-js-exported-param-cmd
  cp.exec(req);
});
