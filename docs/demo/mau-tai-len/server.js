// Demo input with a deliberate command injection (CWE-78). Never run this file.
const { exec } = require("child_process");
const express = require("express");

const app = express();

app.get("/files", (req, res) => {
  // Vulnerable on purpose: the query parameter reaches a shell.
  exec("ls -la " + req.query.dir, (error, stdout) => {
    res.send(error ? "error" : stdout);
  });
});

app.get("/date", (req, res) => {
  // A constant command, for comparison.
  exec("date", (error, stdout) => res.send(stdout));
});

app.listen(3000);
