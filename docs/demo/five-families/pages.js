// Synthetic development data for the four-family scan checks (2026-11-16). Never executed.
// Server-side cross-site scripting (CWE-79), one sink on the line of a command sink (CWE-78)
// and one on the line of a SQL sink (CWE-89).
const express = require("express");
const escapeHtml = require("escape-html");
const mysql = require("mysql");
const { exec } = require("child_process");

const app = express();
const connection = mysql.createConnection({ host: "localhost", user: "app", database: "app" });

app.get("/hello", (req, res) => {
  res.send("<p>Hello " + req.query.name + "</p>");
});

app.get("/hello-safe", (req, res) => {
  // Escaped: no cross-site scripting is expected here.
  res.send("<p>Hello " + escapeHtml(req.query.name) + "</p>");
});

app.get("/echo", (req, res) => {
  // A command sink and an HTML sink on one line.
  exec("echo " + req.query.msg, () => res.send("<pre>" + req.query.msg + "</pre>"));
});

app.get("/find", (req, res) => {
  // A SQL sink and an HTML sink on one line.
  connection.query("SELECT * FROM items WHERE name = '" + req.query.q + "'", () => res.send("<b>" + req.query.q + "</b>"));
});

app.listen(3001);
