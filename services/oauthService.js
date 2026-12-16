function getGoogleAuthUrl (state, codeChallenge) {
  const url = new URL(process.env.GOOGLE_AUTH_ENDPOINT)
  url.searchParams.append('client_id', process.env.GOOGLE_CLIENT_ID)
  url.searchParams.append('redirect_uri', process.env.REDIRECT_URI)
  url.searchParams.append('response_type', 'code')
  url.searchParams.append('scope', 'openid profile email')
  url.searchParams.append('state', state)
  url.searchParams.append('code_challenge', codeChallenge)
  url.searchParams.append('code_challenge_method', 'S256')
  return url.toString()
}

async function exchangeCodeForTokens (code, codeVerifier) {
  const response = await fetch(process.env.GOOGLE_TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      client_secret: process.env.GOOGLE_CLIENT_SECRET,
      code: code,
      grant_type: 'authorization_code',
      redirect_uri: process.env.REDIRECT_URI,
      code_verifier: codeVerifier
    })
  })

  if (!response.ok) {
    const errorData = await response.json()
    throw new Error(JSON.stringify(errorData))
  }

  return response.json()
}

async function getGoogleProfile (idToken) {
  if (!idToken) throw new Error('Missing Google ID token')
  const url = new URL('https://oauth2.googleapis.com/tokeninfo')
  url.searchParams.set('id_token', idToken)
  const response = await fetch(url)
  if (!response.ok) throw new Error('Invalid Google ID token')
  const profile = await response.json()
  if (profile.aud !== process.env.GOOGLE_CLIENT_ID ||
      !['accounts.google.com', 'https://accounts.google.com'].includes(profile.iss) ||
      !profile.sub || Number(profile.exp) * 1000 <= Date.now()) {
    throw new Error('Invalid Google ID token claims')
  }
  return profile
}

function getGithubAuthUrl (state, codeChallenge) {
  const url = new URL('https://github.com/login/oauth/authorize')
  url.searchParams.set('client_id', process.env.GITHUB_CLIENT_ID)
  url.searchParams.set('redirect_uri', process.env.GITHUB_REDIRECT_URI)
  url.searchParams.set('scope', 'read:user')
  url.searchParams.set('state', state)
  url.searchParams.set('code_challenge', codeChallenge)
  url.searchParams.set('code_challenge_method', 'S256')
  return url.toString()
}

async function getGithubProfile (code, codeVerifier) {
  const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: process.env.GITHUB_CLIENT_ID,
      client_secret: process.env.GITHUB_CLIENT_SECRET,
      redirect_uri: process.env.GITHUB_REDIRECT_URI,
      code,
      code_verifier: codeVerifier
    })
  })
  if (!tokenResponse.ok) throw new Error('GitHub token exchange failed')
  const tokens = await tokenResponse.json()
  if (tokens.error || !tokens.access_token) throw new Error('GitHub authorization failed')

  const profileResponse = await fetch('https://api.github.com/user', {
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${tokens.access_token}`,
      'User-Agent': 'Batcave-Auth-Project'
    }
  })
  if (!profileResponse.ok) throw new Error('GitHub profile request failed')
  const profile = await profileResponse.json()
  if (!profile.id || !profile.login) throw new Error('Incomplete GitHub profile')
  return {
    sub: String(profile.id),
    email: profile.email || null,
    name: profile.name || profile.login
  }
}

const facebookVersion = 'v27.0'

function getFacebookAuthUrl (state) {
  const url = new URL(`https://www.facebook.com/${facebookVersion}/dialog/oauth`)
  url.searchParams.set('client_id', process.env.FACEBOOK_APP_ID)
  url.searchParams.set('redirect_uri', process.env.FACEBOOK_REDIRECT_URI)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('scope', 'public_profile')
  url.searchParams.set('state', state)
  return url.toString()
}

async function readFacebookResponse (response, stage) {
  const data = await response.json().catch(() => null)
  if (!response.ok || data?.error || !data) {
    const metaError = data?.error
    console.error('Facebook OAuth:', stage, {
      status: response.status,
      code: metaError?.code,
      subcode: metaError?.error_subcode,
      traceId: metaError?.fbtrace_id,
      message: metaError?.message
    })
    const error = new Error(`Facebook ${stage} failed`)
    const code = Number.isInteger(metaError?.code) ? `code Meta ${metaError.code}` : `HTTP ${response.status}`
    const subcode = Number.isInteger(metaError?.error_subcode) ? `, sous-code ${metaError.error_subcode}` : ''
    error.publicMessage = `Connexion Facebook impossible à l'étape « ${stage} » (${code}${subcode}). Consultez le terminal du serveur.`
    throw error
  }
  return data
}

async function getFacebookProfile (code) {
  const tokenUrl = new URL(`https://graph.facebook.com/${facebookVersion}/oauth/access_token`)
  tokenUrl.searchParams.set('client_id', process.env.FACEBOOK_APP_ID)
  tokenUrl.searchParams.set('client_secret', process.env.FACEBOOK_APP_SECRET)
  tokenUrl.searchParams.set('redirect_uri', process.env.FACEBOOK_REDIRECT_URI)
  tokenUrl.searchParams.set('code', code)
  const tokenResponse = await fetch(tokenUrl)
  const tokens = await readFacebookResponse(tokenResponse, 'échange du code')
  if (!tokens.access_token) throw new Error('Facebook access token missing')

  const profileUrl = new URL(`https://graph.facebook.com/${facebookVersion}/me`)
  profileUrl.searchParams.set('fields', 'id,name')
  profileUrl.searchParams.set('access_token', tokens.access_token)
  const profileResponse = await fetch(profileUrl)
  const profile = await readFacebookResponse(profileResponse, 'lecture du profil')
  if (!profile.id || !profile.name) throw new Error('Incomplete Facebook profile')
  return { sub: String(profile.id), email: null, name: profile.name }
}

module.exports = {
  getGoogleAuthUrl,
  exchangeCodeForTokens,
  getGoogleProfile,
  getGithubAuthUrl,
  getGithubProfile,
  getFacebookAuthUrl,
  getFacebookProfile
}
