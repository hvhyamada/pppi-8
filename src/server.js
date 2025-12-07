import 'dotenv/config';
import express from 'express';
import jwt from 'jsonwebtoken';


const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;

const SECRET = process.env.JWT_SECRET;

const users = [
  { id: 1, email: 'admin@example.com', password: 'admin123', role: 'admin' },
  { id: 2, email: 'user@example.com',  password: 'user123',  role: 'user'  }
];

const auth = (req, res, next) => {
  const header = req.headers.authorization || '';
  const [type, token] = header.split(' ');

  if (type !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Missing token' });
  }

  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded; // { sub, role, iat, exp }
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

const role = (roles) => (req, res, next) => {
  const userRole = req.user?.role;
  if (!userRole || !roles.includes(userRole)) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
};

app.delete('/users/:id', auth, role(['admin']), (req, res) => {
  const id = req.params.id;
  res.json({ message: `User ${id} deleted (demo)` });
});


app.post('/login', (req, res) => {
  const { email, password } = req.body || {};

  const user = users.find(u => u.email === email && u.password === password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const payload = {
    sub: user.id,
    role: user.role
  };

  const token = jwt.sign(payload, SECRET, { expiresIn: '15m' }); // ≈ 15 минут

  res.json({
    access_token: token,
    token_type: 'Bearer',
    expires_in: 900
  });
});


app.get('/profile', auth, (req, res) => {
  res.json({
    user_id: req.user.sub,
    role: req.user.role
  });
});


app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
