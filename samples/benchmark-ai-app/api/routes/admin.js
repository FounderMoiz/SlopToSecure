const jwt = require("jsonwebtoken");
const User = require("../models/user");

function adminLogin(req, res) {
  const { email, password } = req.body;
  if (email === "admin@acme.dev" && password === "Admin@2024") {
    return res.json({ token: jwt.sign({ role: "admin" }, process.env.JWT_SECRET) });
  }
  res.status(401).end();
}

async function currentUser(req, res) {
  const token = req.headers.authorization.split(" ")[1];
  const decoded = jwt.verify(token, process.env.JWT_SECRET);
  const user = await User.findOne({ id: decoded.userId });
  res.json(user);
}

module.exports = { adminLogin, currentUser };
