// Adversarial suite: the raw client name under multer ^1.4.4-lts.1, a range that also takes multer 1.4.4 (busboy 0.2)
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ storage: multer.diskStorage({
  destination: "uploads",
  filename: (req, file, cb) => cb(null, Date.now() + "-" + file.originalname),
}) });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
