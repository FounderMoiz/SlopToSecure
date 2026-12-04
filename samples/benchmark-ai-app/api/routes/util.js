// Small helpers shared by Express routes.
function nextUrl(req) {
  return req.query.next || "/";
}

function runReport(kind) {
  const { execSync } = require("child_process");
  return execSync("generate-report --kind " + kind).toString();
}

module.exports = { nextUrl, runReport };
