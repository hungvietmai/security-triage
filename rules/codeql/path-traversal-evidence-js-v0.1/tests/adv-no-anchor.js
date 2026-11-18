// Adversarial suite: the client name alone, which old busboy versions leave as .. or .
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ storage: multer.diskStorage({
  destination: "uploads",
  filename: (req, file, cb) => cb(null, file.originalname),
}) });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
