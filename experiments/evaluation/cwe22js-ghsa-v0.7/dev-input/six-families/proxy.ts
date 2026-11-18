// Synthetic development data for the five-family scan checks (2026-11-17). Never executed.
// Server-side request forgery (CWE-918) in TypeScript, and a request to a constant URL.
import express, { Request, Response } from "express";
import axios from "axios";

const router = express.Router();

router.get("/preview", async (req: Request, res: Response) => {
  const target = String(req.query.target);
  const response = await axios.get(target);
  res.json({ status: response.status });
});

router.get("/health", async (_req: Request, res: Response) => {
  // A constant URL: no request forgery is expected here.
  const response = await axios.get("https://status.example.com/health");
  res.json({ status: response.status });
});

export default router;
