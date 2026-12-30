// INTENTIONALLY VULNERABLE - FOR LOCAL SCANNER TESTING ONLY. All values are fake.
const express = require("express");
const { exec } = require("child_process");

const app = express();

// Fake GitHub token for secret-detection testing
const GITHUB_TOKEN = "ghp_FakeTestToken0000000000000000000abcd";

app.get("/search", (req, res) => {
  // Reflected XSS
  res.send("<p>Results for " + req.query.q + "</p>");
});

app.get("/run", (req, res) => {
  // Command injection
  exec("ls " + req.query.dir, (err, out) => res.send(out));
});

app.get("/render", (req, res) => {
  const el = document.getElementById("out");
  el.innerHTML = req.query.html;
});

module.exports = { app, GITHUB_TOKEN };
