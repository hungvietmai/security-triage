// Adversarial suite: options that are not an object literal
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const options = require("./options");
const upload = multer(options);
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
