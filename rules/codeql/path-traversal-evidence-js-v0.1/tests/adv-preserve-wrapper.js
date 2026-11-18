// Adversarial suite: preservePath on an instance made in a way the pack does not recognise as a multer call
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const other = multer.call(null, { dest: "other", preservePath: true });
const upload = multer({ dest: "uploads" });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
