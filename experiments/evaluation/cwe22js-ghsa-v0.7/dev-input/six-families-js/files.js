// Synthetic development data for the six-family scan checks (2026-11-18). Never executed.
// Express handlers that read files (CWE-22): tainted paths, paths made safe, a constant path, and
// one line that also runs a command (CWE-78), so that the two families stay apart.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { exec } = require("child_process");

const app = express();
const ROOT = path.join(__dirname, "public");

// Tainted: the query names the file to send.
app.get("/download", (req, res) => {
  res.sendFile(path.join(ROOT, req.query.file));
});

// Tainted: a route parameter is read as a path.
app.get("/read/:name", (req, res) => {
  fs.readFile(req.params.name, "utf8", (error, text) => res.send(text));
});

// Made safe: only the last path component is kept.
app.get("/basename", (req, res) => {
  fs.readFile(path.join(ROOT, path.basename(req.query.file)), "utf8", (error, text) => res.send(text));
});

// Made safe: resolved and checked to stay inside ROOT.
app.get("/inside", (req, res) => {
  const target = path.resolve(ROOT, req.query.file);
  if (!target.startsWith(ROOT + path.sep)) {
    return res.status(400).end();
  }
  fs.readFile(target, "utf8", (error, text) => res.send(text));
});

// Constant path.
app.get("/about", (req, res) => {
  fs.readFile(path.join(ROOT, "about.txt"), "utf8", (error, text) => res.send(text));
});

// One line with a file read and a command, both from the query.
app.get("/both", (req, res) => {
  fs.readFile(req.query.log, "utf8", () => exec("tail " + req.query.log, (e, out) => res.send(out)));
});

module.exports = app;
