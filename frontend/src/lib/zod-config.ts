import { z } from "zod";

// zod 4 compiles object schemas with `new Function` when it can, and probes for that ability the
// first time an object schema is built. The Content-Security-Policy forbids eval, so the probe
// only produces a CSP violation report; `jitless` skips both. Schemas are built when their modules
// load, so this module must be imported before any of them: it is main.tsx's first import.
z.config({ jitless: true });
