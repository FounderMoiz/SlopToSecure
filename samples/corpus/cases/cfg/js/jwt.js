const jwt = require('jsonwebtoken');
const t = jwt.sign({ id: 1, role: 'user' }, 'super-secret-signing-key');
