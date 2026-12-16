const express = require('express');
const path = require('path');
const checkAuth = require('../middlewares/checkAuth');
const router = express.Router();

router.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(path.join(__dirname, '../views', 'bat-computer.html'));
});

module.exports = router;
