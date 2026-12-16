const express = require('express');
const path = require('path');
const authController = require('../controllers/authController');

const router = express.Router();

router.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, '../views', 'login.html'));
});

router.post('/login', authController.login);
router.post('/logout', authController.logout);

router.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../views', 'register.html'));
});

router.get('/change-password', (req, res) => {
    res.sendFile(path.join(__dirname, '../views', 'change-password.html'));
});

router.post('/register', authController.register);

router.post('/setup-2fa', authController.setup2FA);
router.post('/confirm-2fa', authController.confirm2FA);
router.post('/api/verify-2fa', authController.verify2FA);

module.exports = router;
