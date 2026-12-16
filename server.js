const express = require('express');
require('dotenv').config();
const authRouter = require('./routes/authRoutes');
const apiRouter = require('./routes/apiRoutes');
const batRouter = require('./routes/bat');
const helmet = require('helmet');
const session = require('express-session');

const app = express();


app.use(helmet());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 5 * 60 * 1000,
  },
}));
app.use(authRouter);
app.use('/api', apiRouter);
app.use(batRouter);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`);
});
