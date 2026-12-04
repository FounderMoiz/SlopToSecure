const express = require("express");
const { nextUrl, runReport } = require("./util");
const router = express.Router();

router.get("/after-login", (req, res) => {
  const target = nextUrl(req);
  res.redirect(target);
});

router.get("/report", (req, res) => {
  res.type("text").send(runReport(req.query.kind));
});

router.get("/report/daily", (req, res) => {
  res.type("text").send(runReport("daily"));
});

module.exports = router;
