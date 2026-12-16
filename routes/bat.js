const express = require('express');
const path = require('path');
const router = express.Router();
const checkAuth = require('../middlewares/checkAuth');

router.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(path.join(__dirname, '../views', 'bat-computer.html'));
});

module.exports = router;
