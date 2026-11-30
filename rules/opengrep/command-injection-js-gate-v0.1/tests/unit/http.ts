import { exec } from 'node:child_process';
import { quote } from 'shell-quote';
fastify.post('/run', async (request: any, reply: any) => {
  // ruleid: st-og-js-http-cmd
  exec(request.query.command);
  // ruleid: st-og-js-http-cmd
  exec(request.body.command);
  // ruleid: st-og-js-http-cmd
  exec(request.params.command);
  // ruleid: st-og-js-http-cmd
  exec(request.headers['x-command']);
  // ok: st-og-js-http-cmd
  exec(quote([request.body.command]));
});
fastify.route({ method: 'POST', url: '/object', handler: async (incoming: any, reply: any) => {
  // ruleid: st-og-js-http-cmd
  exec(incoming.body.command);
} });

// Fix round 3: Koa router fields, including middleware before the handler.
router.post('/koa-post', middleware, async (ctx: any, next: any) => {
  // ruleid: st-og-js-http-cmd
  exec(ctx.request.body.command);
  // ruleid: st-og-js-http-cmd
  exec(ctx.request.query.command);
  // ruleid: st-og-js-http-cmd
  exec(ctx.request.headers['x-command']);
});
router.get('/koa-get', middleware, async (ctx: any, next: any) => {
  // ruleid: st-og-js-http-cmd
  exec(ctx.request.params.command);
  // ruleid: st-og-js-http-cmd
  exec(ctx.params.command);
  // ruleid: st-og-js-http-cmd
  exec(ctx.query.command);
});
async function namedKoaRouter(ctx: any) {
  // ruleid: st-og-js-http-cmd
  exec(ctx.request.body.command);
}
router.post('/koa-named', middleware, namedKoaRouter);
