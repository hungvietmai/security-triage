// Adversarial suite: another upload middleware also sets req.files
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const fileUpload = require("express-fileupload");
app.use(fileUpload());
const upload = multer({ dest: "uploads" });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
