// Adversarial suite: a second multer instance with a storage the pack cannot read
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const custom = require("./storage");
const upload = multer({ dest: "uploads" });
const other = multer({ storage: custom });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
