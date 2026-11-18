// Adversarial suite: disk-storage options built for a storage function the pack does not recognise
const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const app = express();
const { diskStorage } = require("./local-multer");
const storage = diskStorage({ destination: "uploads", filename: (req, file, cb) => cb(null, req.body.n) });
const upload = multer({ dest: "uploads" });
app.post("/u", upload.single("f"), (req, res) => {
  fs.readFileSync(req.file.path); // kept
  fs.unlinkSync(path.join(path.dirname(req.file.path), "x.json")); // kept
  res.end();
});
