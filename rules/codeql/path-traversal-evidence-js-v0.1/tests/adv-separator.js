// Adversarial suite: a constant with a separator before the client name
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ storage: multer.diskStorage({
  destination: "uploads",
  filename: (req, file, cb) => cb(null, "a/" + file.originalname + Date.now()),
}) });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
