// Adversarial suite: a middleware sets req.file itself
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
app.use((req, res, next) => { req.file = { path: req.query.p }; next(); });
const upload = multer({ dest: "uploads" });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
