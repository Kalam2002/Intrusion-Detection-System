// server.js
const express = require('express');
const useragent = require('useragent');
const requestIp = require('request-ip');
const geoip = require('geoip-lite');
const cookieParser = require('cookie-parser');
const dns = require('dns').promises;

const app = express();
app.use(express.json());
app.use(cookieParser());

// Simple in-memory store (replace with DB in prod)
const accesses = [];

app.use(async (req, res, next) => {
  const start = process.hrtime.bigint();

  // Get IP (works with proxies if you set trust proxy)
  // In production: app.set('trust proxy', true) if behind reverse proxy
  const ip = requestIp.getClientIp(req) || req.ip;

  // User agent parse
  const ua = useragent.parse(req.headers['user-agent'] || '');

  // GeoIP (note: database is local and approximate)
  const geo = geoip.lookup(ip) || {};

  // TLS/cipher info (only for HTTPS)
  const socket = req.socket || {};
  let tls = null;
  if (socket.getCipher) {
    try {
      tls = {
        authorized: req.client && req.client.authorized,
        cipher: socket.getCipher ? socket.getCipher() : undefined,
        protocol: socket.getProtocol ? socket.getProtocol() : undefined,
      };
    } catch (e) { /* ignore */ }
  }

  // Optional reverse DNS (non-blocking)
  let rev = null;
  try {
    const names = await dns.reverse(ip).catch(() => null);
    rev = names && names.length ? names[0] : null;
  } catch (e) { rev = null; }

  // Build record (avoid storing secrets like tokens)
  const rec = {
    time: new Date().toISOString(),
    ip,
    reverseDns: rev,
    geo, // country, region, city
    method: req.method,
    url: req.originalUrl,
    status: null, // fill after response
    responseTimeMs: null, // fill after response
    userAgent: {
      raw: req.headers['user-agent'],
      family: ua.family,
      major: ua.major,
      minor: ua.minor,
      os: ua.os.toString(),
      device: ua.device.toString(),
    },
    headers: {
      referer: req.headers.referer || req.headers.referrer || null,
      acceptLanguage: req.headers['accept-language'] || null
    },
    cookies: req.cookies || {},
    headersAll: req.headers, // optional: careful with sensitive headers
    tls,
  };

  // After response finishes, set status and timing and store
  res.on('finish', () => {
    const end = process.hrtime.bigint();
    const durationMs = Number(end - start) / 1e6;
    rec.status = res.statusCode;
    rec.responseTimeMs = Math.round(durationMs);
    // Save to memory (or database)
    accesses.push(rec);
    console.log('Access Log:', rec);
  });

  next();
});

// Endpoint to view gathered users (protect this endpoint)
app.get('/access-logs', (req, res) => {
  // In production: require auth + pagination + filtering
  res.json({ count: accesses.length, accesses: accesses.slice(-100) });
});

app.get('/', (req, res) => {
  res.send('Hello world');
});

app.listen(3000, () => console.log('Server running on :3000'));
