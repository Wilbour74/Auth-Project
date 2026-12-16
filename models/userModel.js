const db = require('../config/db')

// Sauvegarde la session OAuth temporaire (Anti-CSRF et PKCE)
function saveOAuthSession (state, codeVerifier) {
  const statement = db.prepare(`
        INSERT INTO oauth_sessions (state, code_verifier) 
        VALUES (?, ?)
    `)
  return statement.run(state, codeVerifier)
}

// Récupère les informations de session liées au 'state'
function getOAuthSession (state) {
  const statement = db.prepare(`SELECT code_verifier FROM oauth_sessions WHERE state = ?`)
  return statement.get(state)
}

// Supprime la session OAuth une fois qu'elle a été consommée
function deleteOAuthSession (state) {
  const statement = db.prepare(`DELETE FROM oauth_sessions WHERE state = ?`)
  return statement.run(state)
}

function upsertOAuthUser (provider, userProfile) {
  db.prepare(`INSERT INTO oauth_users (provider, provider_user_id, email, name) VALUES (?, ?, ?, ?)
    ON CONFLICT(provider, provider_user_id) DO UPDATE SET email = excluded.email, name = excluded.name`)
    .run(provider, userProfile.sub, userProfile.email, userProfile.name || userProfile.email || userProfile.sub)
  return db.prepare('SELECT * FROM oauth_users WHERE provider = ? AND provider_user_id = ?').get(provider, userProfile.sub)
}

module.exports = {
  saveOAuthSession,
  getOAuthSession,
  deleteOAuthSession,
  upsertOAuthUser
}
