const cp = require('child_process');
const quote = require('shell-quote').quote;
function decorate(value) { return 'echo ' + value; }
app.get('/query', (req, res) => {
  // ruleid: st-og-js-http-cmd
  cp.exec(req.query.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(decorate(req.body.command));
  // ruleid: st-og-js-http-cmd
  cp.exec(req.params.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(req.headers['x-command']);
  // ruleid: st-og-js-http-cmd
  cp.spawn('printf', [req.query.command], { shell: true });
  // ruleid: st-og-js-http-cmd
  cp.exec(JSON.stringify(req.body.command));
  // ok: st-og-js-http-cmd
  cp.exec(quote([req.query.command]));
  // ok: st-og-js-http-cmd
  cp.exec('echo constant');
  // ok: st-og-js-http-cmd
  cp.spawn('printf', [req.query.command]);
});
koa.use(async (ctx, next) => {
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.body.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.query.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.query.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.params.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.headers['x-command']);
});
// The callback binding, not its spelling, identifies the request.
app.post('/alias', (incoming, response) => {
  // ruleid: st-og-js-http-cmd
  cp.exec(incoming.body.command);
});
function namedHandler(incoming, response) {
  // ruleid: st-og-js-http-cmd
  cp.exec(incoming.query.command);
}
app.post('/named', namedHandler);
function unrelated(request) {
  // ok: st-og-js-http-cmd
  cp.exec(request.params.command);
}
unrelated({ params: { command: 'echo constant' } });

// Fix round 3: shell command construction from a registered request.
app.post('/constructed', (req, res) => {
  const x = req.body.command;
  // ruleid: st-og-js-http-cmd
  cp.exec(`git log ${x}`);
  // ruleid: st-og-js-http-cmd
  cp.execSync('rm -rf ' + x);
  // ruleid: st-og-js-http-cmd
  cp.spawn(`tar ${x}`, { shell: true });
  let builtCommand = 'git log ';
  builtCommand += x;
  // ruleid: st-og-js-http-cmd
  cp.exec(builtCommand);
  // ok: st-og-js-http-cmd
  cp.exec(`git log ${'--oneline'}`);
});

// Fix round 3: Koa router fields, including middleware before the handler.
router.post('/koa-post', middleware, async (ctx, next) => {
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.body.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.query.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.headers['x-command']);
});
router.get('/koa-get', middleware, async (ctx, next) => {
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.params.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.params.command);
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.query.command);
});
async function namedKoaRouter(ctx) {
  // ruleid: st-og-js-http-cmd
  cp.exec(ctx.request.body.command);
}
router.post('/koa-named', middleware, namedKoaRouter);
