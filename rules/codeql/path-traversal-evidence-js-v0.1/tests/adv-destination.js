// Adversarial suite: a destination taken from the request
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ storage: multer.diskStorage({
  destination: (req, file, cb) => cb(null, path.join(__dirname, "uploads", req.body.folder)),
  filename: (req, file, cb) => cb(null, Date.now() + ".bin"),
}) });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
