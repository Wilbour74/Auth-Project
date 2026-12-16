const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { authenticator } = require('@otplib/preset-v11');
const qrcode = require('qrcode');
const db = require('../config/db');
const cryptoService = require('../services/cryptoService')
const oauthService = require('../services/oauthService')
const userModel = require('../models/userModel')

const getCookie = (req, name) => req.headers.cookie
    ?.split(';')
    .map(cookie => cookie.trim())
    .find(cookie => cookie.startsWith(`${name}=`))
    ?.slice(name.length + 1);

const cookieOptions = {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
};
const accessDuration = 15 * 60 * 1000;
const refreshDuration = 7 * 24 * 60 * 60 * 1000;

function setAccessToken(res, user) {
    const token = jwt.sign(
        { id: user.id, username: user.username || user.name, provider: user.provider || 'local' },
        process.env.SESSION_SECRET,
        { expiresIn: accessDuration / 1000 }
    );
    res.cookie('token', token, { ...cookieOptions, maxAge: accessDuration });
}

function getPendingUser(req, step) {
    const pending = req.session.twoFactor;
    const { username } = req.body || {};
    if (!pending || pending.step !== step || username !== pending.username || Date.now() >= pending.expiresAt) {
        return null;
    }
    return db.prepare('SELECT * FROM users WHERE id = ?').get(pending.userId);
}

function checkCode(req, user) {
    const code = req.body?.code;
    return user.two_factor_secret && typeof code === 'string'
        && /^\d{6}$/.test(code) && authenticator.check(code, user.two_factor_secret);
}

exports.login = async (req, res, next) => {
    const { username, password } = req.body || {};
    delete req.session.twoFactor;

    try {
        const user = typeof username === 'string'
            ? db.prepare('SELECT * FROM users WHERE username = ?').get(username)
            : null;
        if (!user || typeof password !== 'string' || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: 'Nom d’utilisateur ou mot de passe incorrect' });
        }

        const needsSetup = user.two_factor_enabled !== 1 || !user.two_factor_secret;
        req.session.regenerate(error => {
            if (error) return next(error);

            // Le mot de passe validé autorise seulement l’étape 2FA pendant cinq minutes.
            req.session.twoFactor = {
                userId: user.id,
                username: user.username,
                step: needsSetup ? 'setup' : 'verify',
                expiresAt: Date.now() + 5 * 60 * 1000,
            };

            if (needsSetup) {
                return res.status(403).json({
                    error: 'Activez la double authentification pour vous connecter.',
                    requires2FASetup: true,
                });
            }

            return res.json({ message: '2FA requis', requires2FA: true, username: user.username });
        });
    } catch (error) {
        next(error);
    }
};

exports.logout = (req, res) => {
    const refreshToken = getCookie(req, 'refreshToken');

    try {
        if (refreshToken) {
            db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
        }

        delete req.session.twoFactor;
        res.clearCookie('token', cookieOptions);
        res.clearCookie('refreshToken', cookieOptions);
        return res.json({ message: 'Déconnexion et révocation réussies.' });
    } catch (error) {
        console.error('Erreur lors de la déconnexion :', error);
        return res.status(500).json({ error: 'Erreur serveur lors de la déconnexion' });
    }
};

exports.register = async (req, res) => {
    const { username, password } = req.body || {};

    if (!username || !password) {
        return res.status(400).json('Username et password sont requis');
    }

    if (password.length < 8) {
        return res.status(400).json('Le mot de passe doit contenir au moins 8 caractères');
    }

    const formattedUsername = username.trim();

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const existingUser = db.prepare('SELECT * FROM users WHERE username = ?').get(formattedUsername);

        if (existingUser) {
            return res.status(409).json('Nom d\'utilisateur déjà utilisé');
        }

        db.prepare('INSERT INTO users (username, password) VALUES (?, ?)')
            .run(formattedUsername, hashedPassword);
        return res.status(201).json('Utilisateur enregistré avec succès');
    } catch (error) {
        console.error('Erreur lors de l\'enregistrement de l\'utilisateur :', error);
        return res.status(500).json('Erreur lors de l\'enregistrement de l\'utilisateur');
    }
};

exports.changePassword = async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};

    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
        return res.status(400).json({ error: 'Ancien et nouveau mots de passe requis' });
    }

    const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9\s])[\s\S]{12,}$/;
    if (!strongPasswordRegex.test(newPassword)) {
        return res.status(400).json({
            error: 'Le nouveau mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial',
        });
    }

    try {
        const user = db.prepare('SELECT password FROM users WHERE id = ?').get(req.user.id);
        if (!user) {
            return res.status(404).json({ error: 'Utilisateur introuvable' });
        }

        if (!(await bcrypt.compare(currentPassword, user.password))) {
            return res.status(400).json({ error: 'Ancien mot de passe incorrect' });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashedPassword, req.user.id);

        return res.json({ message: 'Mot de passe modifié avec succès' });
    } catch (error) {
        console.error('Erreur lors du changement de mot de passe :', error);
        return res.status(500).json({ error: 'Erreur serveur lors du changement de mot de passe' });
    }
};

exports.submitReport = (req, res) => {
    const { content } = req.body;
    const userId = req.user.id;

    if (!content) {
        return res.status(400).json('Le contenu du rrouterort est requis');
    }

    try {
        db.prepare('INSERT INTO reports (content, user_id) VALUES (?, ?)').run(content, userId);
        return res.status(201).json('Rrouterort soumis avec succès', '');
    } catch (error) {
        console.error('Erreur lors de la soumission du rrouterort :', error);
        return res.status(500).json('Erreur lors de la soumission du rrouterort');
    }
};

exports.refreshToken = (req, res) => {
    const refreshToken = getCookie(req, 'refreshToken');
    if (!refreshToken) {
        return res.status(401).json({ error: 'Accès refusé' });
    }

    const storedToken = db.prepare('SELECT * FROM refresh_tokens WHERE token = ?').get(refreshToken);
    if (!storedToken || Date.now() >= Date.parse(storedToken.expires_at)) {
        return res.status(401).json({ error: 'Session expirée, reconnectez-vous' });
    }

    if (storedToken.oauth_user_id !== null) {
        const oauthUser = db.prepare('SELECT * FROM oauth_users WHERE id = ?').get(storedToken.oauth_user_id);
        if (!oauthUser) return res.status(401).json({ error: 'Session expirée, reconnectez-vous' });
        setAccessToken(res, { ...oauthUser, username: oauthUser.name });
        return res.json({ message: 'Jeton d’accès rafraîchi.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(storedToken.user_id);
    if (!user || user.two_factor_enabled !== 1 || !user.two_factor_secret) {
        return res.status(401).json({ error: 'Session expirée, reconnectez-vous' });
    }

    setAccessToken(res, user);
    return res.json({ message: 'Jeton d’accès rafraîchi.' });
};

exports.setup2FA = async (req, res) => {
    const user = getPendingUser(req, 'setup');
    if (!user) {
        return res.status(401).json({ error: 'Reconnectez-vous pour configurer la 2FA.' });
    }
    if (user.two_factor_enabled === 1 && user.two_factor_secret) {
        return res.status(400).json({ error: 'La 2FA est déjà activée.' });
    }

    const secret = user.two_factor_secret || authenticator.generateSecret();
    db.prepare('UPDATE users SET two_factor_secret = ?, two_factor_enabled = 0 WHERE id = ?').run(secret, user.id);

    const uri = authenticator.keyuri(user.username, 'Batcave', secret);
    const qrCode = await qrcode.toDataURL(uri);
    return res.set('Cache-Control', 'no-store').json({ qrCode, secret });
};

exports.confirm2FA = (req, res) => {
    const user = getPendingUser(req, 'setup');
    if (!user || user.two_factor_enabled !== 0 || !checkCode(req, user)) {
        return res.status(401).json({ error: 'Code incorrect ou session de configuration expirée.' });
    }

    db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id);
    delete req.session.twoFactor;
    return res.json({ success: true, message: '2FA activée. Reconnectez-vous pour terminer.' });
};

exports.verify2FA = (req, res) => {
    const user = getPendingUser(req, 'verify');
    if (!user || user.two_factor_enabled !== 1 || !checkCode(req, user)) {
        return res.status(401).json({ error: 'Code 2FA invalide ou connexion expirée.' });
    }

    const refreshToken = crypto.randomBytes(40).toString('hex');
    const expiresAt = new Date(Date.now() + refreshDuration).toISOString();
    db.prepare('INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)')
        .run(refreshToken, user.id, expiresAt);

    delete req.session.twoFactor;
    setAccessToken(res, user);
    res.cookie('refreshToken', refreshToken, { ...cookieOptions, maxAge: refreshDuration });
    return res.json({ success: true, message: 'Authentification double facteur réussie !' });
};

exports.redirectToGoogle = (req, res) => {
    const state = `google.${cryptoService.generateState()}`
    const codeVerifier = cryptoService.generateCodeVerifier()
    const codeChallenge = cryptoService.generateCodeChallenge(codeVerifier)

    // Persistance temporaire de la session PKCE
    userModel.saveOAuthSession(state, codeVerifier)

    // Construction de l'URL via le service dédié
    const authUrl = oauthService.getGoogleAuthUrl(state, codeChallenge)

    res.redirect(authUrl)
}

exports.handleGoogleCallback = async (req, res) => {
    const { code, state } = req.query
    if (typeof code !== 'string' || typeof state !== 'string' || !state.startsWith('google.')) {
        return res.status(400).send('Invalid Google authorization response.')
    }
    const session = userModel.getOAuthSession(state)
    if (!session) {
        return res.status(403).send('Invalid state token. Access Denied.')
    }
    userModel.deleteOAuthSession(state)

    try {
        const tokens = await oauthService.exchangeCodeForTokens(
            code,
            session.code_verifier
        )

        const userProfile = await oauthService.getGoogleProfile(tokens.id_token)
        completeOAuthLogin(res, 'google', userProfile)
    } catch (error) {
        console.error(error)
        res.status(500).send('Authentication workflow failed.')
    }
}

function completeOAuthLogin (res, provider, profile) {
    const user = userModel.upsertOAuthUser(provider, profile)
    const refreshToken = crypto.randomBytes(40).toString('hex')
    db.prepare('INSERT INTO refresh_tokens (token, oauth_user_id, expires_at) VALUES (?, ?, ?)')
        .run(refreshToken, user.id, new Date(Date.now() + refreshDuration).toISOString())
    setAccessToken(res, user)
    res.cookie('refreshToken', refreshToken, { ...cookieOptions, maxAge: refreshDuration })
    res.redirect('/bat-computer')
}

exports.redirectToGithub = (req, res) => {
    if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET || !process.env.GITHUB_REDIRECT_URI) {
        return res.status(503).send('GitHub login is not configured.')
    }
    const state = `github.${cryptoService.generateState()}`
    const codeVerifier = cryptoService.generateCodeVerifier()
    const codeChallenge = cryptoService.generateCodeChallenge(codeVerifier)
    userModel.saveOAuthSession(state, codeVerifier)
    res.redirect(oauthService.getGithubAuthUrl(state, codeChallenge))
}

exports.handleGithubCallback = async (req, res) => {
    const { code, state } = req.query
    if (typeof code !== 'string' || typeof state !== 'string' || !state.startsWith('github.')) {
        return res.status(400).send('Invalid GitHub authorization response.')
    }
    const session = userModel.getOAuthSession(state)
    if (!session) return res.status(403).send('Invalid state token. Access Denied.')
    userModel.deleteOAuthSession(state)

    try {
        const profile = await oauthService.getGithubProfile(code, session.code_verifier)
        completeOAuthLogin(res, 'github', profile)
    } catch (error) {
        console.error(error)
        res.status(500).send('GitHub authentication failed.')
    }
}

exports.redirectToFacebook = (req, res) => {
    if (!process.env.FACEBOOK_APP_ID || !process.env.FACEBOOK_APP_SECRET || !process.env.FACEBOOK_REDIRECT_URI) {
        return res.status(503).send('Facebook login is not configured.')
    }
    const state = `facebook.${cryptoService.generateState()}`
    userModel.saveOAuthSession(state, '')
    res.redirect(oauthService.getFacebookAuthUrl(state))
}

exports.handleFacebookCallback = async (req, res) => {
    const { code, state } = req.query
    if (typeof code !== 'string' || typeof state !== 'string' || !state.startsWith('facebook.')) {
        return res.status(400).send('Invalid Facebook authorization response.')
    }
    const session = userModel.getOAuthSession(state)
    if (!session) return res.status(403).send('Invalid state token. Access Denied.')
    userModel.deleteOAuthSession(state)

    try {
        const profile = await oauthService.getFacebookProfile(code)
        completeOAuthLogin(res, 'facebook', profile)
    } catch (error) {
        console.error(error)
        res.status(502).type('text/plain').send(error.publicMessage || 'Connexion Facebook impossible. Consultez le terminal du serveur.')
    }
}
