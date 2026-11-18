// Control suite: the adversarial suites' sinks under a proven configuration, so a kept sink there
// is kept because of the defect each one adds.
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const upload = multer({ dest: "uploads" });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // proven
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // proven
  res.end();
});
