import { run } from './sink';
fastify.post('/run', async (request: any, reply: any) => { run(request.body.command); });
