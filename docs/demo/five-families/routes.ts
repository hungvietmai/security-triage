// Synthetic development data for the three-family scan checks (2026-11-15). Never executed.
// A TypeScript file with a command sink (CWE-78) and SQL sinks (CWE-89).
import express, { Request, Response } from "express";
import { Client } from "pg";
import { exec } from "child_process";

const router = express.Router();
const client = new Client();

router.get("/account/:id", async (req: Request, res: Response) => {
  const result = await client.query(`SELECT * FROM accounts WHERE id = ${req.params.id}`);
  res.json(result.rows);
});

router.get("/account-safe/:id", async (req: Request, res: Response) => {
  // A parameterized query: no SQL injection is expected here.
  const result = await client.query("SELECT * FROM accounts WHERE id = $1", [req.params.id]);
  res.json(result.rows);
});

router.post("/archive", (req: Request, res: Response) => {
  exec("tar czf /tmp/out.tgz " + req.body.folder, () => res.end());
});

export default router;
