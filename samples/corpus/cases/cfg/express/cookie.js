app.post('/login', (req, res) => {
  res.cookie('session', token);
});
