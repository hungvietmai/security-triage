// Synthetic development data for the three-family scan checks (2026-11-15). Never executed.
// A JavaScript file with command sinks (CWE-78) and SQL sinks (CWE-89), one pair on one line.
const express = require("express");
const mysql = require("mysql");
const { exec, execSync } = require("child_process");

const app = express();
const connection = mysql.createConnection({ host: "localhost", user: "app", database: "app" });

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error, stdout) => res.send(stdout));
});

app.get("/version", (req, res) => {
  res.send(execSync("git --version").toString());
});

app.get("/user", (req, res) => {
  connection.query("SELECT * FROM users WHERE id = " + req.query.id, (error, rows) => res.json(rows));
});

app.get("/search", (req, res) => {
  const sql = `SELECT * FROM items WHERE name LIKE '%${req.query.q}%'`;
  connection.query(sql, (error, rows) => res.json(rows));
});

app.get("/safe", (req, res) => {
  // A parameterized query: no SQL injection is expected here.
  connection.query("SELECT * FROM users WHERE id = ?", [req.query.id], (error, rows) => res.json(rows));
});

app.get("/dump", (req, res) => {
  // A SQL sink and a command sink on one line.
  connection.query("SELECT * FROM " + req.query.table, () => exec("mysqldump " + req.query.table, () => res.end()));
});

app.listen(3000);
