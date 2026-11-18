// Adversarial suite: the callback is handed to code the pack does not follow
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
function decide(file, done) { done(null, file.originalname); }
const upload = multer({ storage: multer.diskStorage({
  destination: "uploads",
  filename: (req, file, cb) => decide(file, cb),
}) });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
