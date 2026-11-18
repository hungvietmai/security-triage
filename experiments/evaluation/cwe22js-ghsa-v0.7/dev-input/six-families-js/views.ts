// Synthetic development data for the four-family scan checks (2026-11-16). Never executed.
// A TypeScript route with server-side cross-site scripting (CWE-79).
import express, { Request, Response } from "express";

const router = express.Router();

router.get("/greet", (req: Request, res: Response) => {
  res.send(`<h1>Welcome ${req.query.name}</h1>`);
});

router.get("/greet-text", (req: Request, res: Response) => {
  // Sent as plain text: no cross-site scripting is expected here.
  res.type("text/plain").send(`Welcome ${req.query.name}`);
});

export default router;
