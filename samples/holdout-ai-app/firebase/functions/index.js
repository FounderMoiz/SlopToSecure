const functions = require("firebase-functions");
const admin = require("firebase-admin");
admin.initializeApp();

exports.setRole = functions.https.onRequest(async (req, res) => {
  await admin.auth().setCustomUserClaims(req.body.uid, { role: req.body.role });
  res.send("ok");
});

exports.render = functions.https.onRequest((req, res) => {
  res.send(`<p>${req.query.msg}</p>`);
});

exports.calc = functions.https.onRequest((req, res) => {
  const result = eval(req.query.expr);
  res.json({ result });
});
