const express = require('express');
const checkAuth = require('../middlewares/checkAuth');
const authController = require('../controllers/authController');

const router = express.Router();

router.post('/auth/refresh', authController.refreshToken);

router.use(checkAuth);

router.get('/secrets', (req, res) => {
    const gadgets = [
        { name: 'Batarang', desc: 'Un boomerang en forme de chauve-souris utilisé par Batman.', icon: 'fa-shuriken' },
        { name: 'Batmobile', desc: 'La voiture emblématique de Batman, équipée de gadgets et d\'armes.', icon: 'fa-car' },
        { name: 'Cape de Batman', desc: 'Une cape spéciale qui permet à Batman de planer et de se camoufler.', icon: 'fa-flag' },
        { name: 'Bat-Signal', desc: 'Un projecteur utilisé pour routereler Batman en cas d\'urgence.', icon: 'fa-lightbulb' },
    ];

    res.json({ gadgets });
});

router.get('/me', (req, res) => {
    res.json({ username: req.user.username, id: req.user.id, provider: req.user.provider });
});

router.post('/auth/change-password', authController.changePassword);
router.post('/reports', authController.submitReport);
module.exports = router;
