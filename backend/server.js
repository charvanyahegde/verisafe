const path = require('path');
const express = require('express');
const analysisRouter = require('./routes/analysis');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = path.resolve(__dirname, '..');

// Basic security headers for local & deployment safety
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Allow bounded 4MB JSON payloads on brand image verification while keeping 64KB limit elsewhere
app.use('/api/verify/brand', express.json({ limit: '4mb' }));
app.use(express.json({ limit: '64kb' }));

// API routes
app.use('/api', analysisRouter);

// Serve local html5-qrcode library offline without requiring third-party CDN
app.get('/vendor/html5-qrcode.min.js', (req, res) => {
  res.sendFile(path.join(ROOT_DIR, 'node_modules', 'html5-qrcode', 'html5-qrcode.min.js'));
});

// Serve static frontend files
app.use('/frontend', express.static(path.join(ROOT_DIR, 'frontend')));
app.use('/assets', express.static(path.join(ROOT_DIR, 'assets')));

app.get('/', (req, res) => {
  res.sendFile(path.join(ROOT_DIR, 'index.html'));
});

// JSON error fallback for malformed request bodies
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON request payload.' });
  }
  return res.status(500).json({ error: 'Unexpected server error.' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`VeriSafe server running at http://localhost:${PORT}`);
  });
}

module.exports = app;
