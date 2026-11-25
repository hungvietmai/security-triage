// Synthetic go/no-go cases for the strict prefix variant (never executed).
// The comment on each handler says whether the strict variant must report its sink.
const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const root = path.resolve(__dirname, "files");
const rootSlash = root + path.sep;
const ROOT_CONST = "/srv/files/";

// REPORT: prefix check without a separator.
app.get("/no-sep", (req, res) => {
  const file = path.resolve(root, req.query.name);
  if (!file.startsWith(root)) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// SILENT: prefix check with path.sep.
app.get("/sep", (req, res) => {
  const file = path.resolve(root, req.query.name);
  if (!file.startsWith(root + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// SILENT: prefix check with '/'.
app.get("/slash", (req, res) => {
  const file = path.resolve(root, req.query.name);
  if (!file.startsWith(root + "/")) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// SILENT: prefix check with a variable holding root + path.sep.
app.get("/sep-var", (req, res) => {
  const file = path.resolve(root, req.query.name);
  if (!file.startsWith(rootSlash)) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// SILENT: prefix check with a constant ending in '/'.
app.get("/const", (req, res) => {
  const file = path.resolve(ROOT_CONST, req.query.name);
  if (!file.startsWith(ROOT_CONST)) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// SILENT: path.relative check (standard query is silent too).
app.get("/relative", (req, res) => {
  const file = path.resolve(root, req.query.name);
  const rel = path.relative(root, file);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return res.status(400).end();
  res.send(fs.readFileSync(file));
});

// REPORT (both): no check at all.
app.get("/none", (req, res) => {
  res.send(fs.readFileSync(path.join(root, req.query.name)));
});

app.listen(3000);
