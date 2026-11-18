// Adversarial suite: the location of an upload overwritten from the request
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ dest: "uploads" });
app.use((req, res, next) => { if (req.file) req.file.path = req.query.p; next(); });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
