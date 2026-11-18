// Synthetic development data for the five-family scan checks (2026-11-17). Never executed.
// Server-side request forgery (CWE-918) in JavaScript: a fully controlled URL with axios and with
// the http module, a controlled host, a controlled path behind a fixed host, a constant URL, and
// one request on the line of a SQL sink (CWE-89).
const express = require("express");
const axios = require("axios");
const http = require("http");
const mysql = require("mysql");

const app = express();
const connection = mysql.createConnection({ host: "localhost", user: "app", database: "app" });

app.get("/proxy", async (req, res) => {
  const response = await axios.get(req.query.url);
  res.json(response.data);
});

app.get("/http", (req, res) => {
  http.get(req.query.target, (upstream) => upstream.pipe(res));
});

app.get("/host", async (req, res) => {
  const response = await axios.get("https://" + req.query.host + "/api/status");
  res.json(response.data);
});

app.get("/avatar", async (req, res) => {
  // Only the path is controlled: the host is fixed.
  const response = await axios.get("https://avatars.example.com/" + req.query.user);
  res.send(response.data);
});

app.get("/status", async (req, res) => {
  // A constant URL: no request forgery is expected here.
  const response = await axios.get("https://status.example.com/health");
  res.json(response.data);
});

app.get("/sync", (req, res) => {
  // A SQL sink and a request on one line.
  connection.query("SELECT * FROM hooks WHERE url = '" + req.query.hook + "'", () => axios.post(req.query.hook).then(() => res.end()));
});

app.listen(3000);
