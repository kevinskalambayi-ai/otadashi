// Serveur OTADASHI : comptes (mots de passe hachés), sauvegarde en ligne, positions et chat.
const { WebSocketServer } = require('ws'), crypto = require('crypto'), fs = require('fs');
const DB = process.env.DB_FILE || 'accounts.json';
let A = {}; try { A = JSON.parse(fs.readFileSync(DB)); } catch {}
let dirty = false;
setInterval(() => { if (dirty) { dirty = false; fs.writeFileSync(DB + '.tmp', JSON.stringify(A)); fs.renameSync(DB + '.tmp', DB); } }, 5000);
setInterval(() => { if (fs.existsSync(DB)) fs.copyFileSync(DB, DB + '.bak'); }, 3600e3); // sauvegarde de sécurité horaire
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hashPw = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const wss = new WebSocketServer({ port: process.env.PORT || 8080, maxPayload: 65536 });
let next = 1; const P = new Map(), S = new Map();
const clean = (s, n) => String(s || '').replace(/[<>]/g, '').slice(0, n);
const num = (v, lim) => Math.max(-lim, Math.min(lim, +v || 0));
const all = (o, except) => { const d = JSON.stringify(o); for (const c of wss.clients) if (c !== except && c.readyState === 1 && c.user) c.send(d); };
const reply = (ws, o) => ws.send(JSON.stringify(o));
wss.on('connection', ws => {
  ws.id = next++; ws.lastChat = 0; ws.fails = 0; ws.user = null;
  reply(ws, { t: 'welcome', id: ws.id });
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.t === 'register' || m.t === 'login') {
      const name = clean(m.name, 16), key = name.toLowerCase(); let a = A[key];
      if (m.t === 'register') {
        if (!/^[A-Za-z0-9_-]{3,16}$/.test(name)) return reply(ws, { t: 'auth', ok: false, err: 'Pseudo : 3 à 16 lettres/chiffres' });
        if (A[key]) return reply(ws, { t: 'auth', ok: false, err: 'Pseudo déjà pris' });
        if (String(m.pass || '').length < 6) return reply(ws, { t: 'auth', ok: false, err: 'Mot de passe trop court' });
        const salt = crypto.randomBytes(16).toString('hex');
        a = A[key] = { name, salt, hash: hashPw(String(m.pass), salt), tokens: [], save: null, created: Date.now() };
      } else {
        const ok = a && ((m.pass && same(hashPw(String(m.pass), a.salt), a.hash)) || (m.token && a.tokens.includes(sha(String(m.token)))));
        if (!ok) { if (++ws.fails >= 5) ws.close(); return reply(ws, { t: 'auth', ok: false, err: 'Pseudo ou mot de passe incorrect' }); }
      }
      const token = crypto.randomBytes(24).toString('hex'); a.tokens = [...a.tokens.slice(-4), sha(token)]; dirty = true;
      for (const c of wss.clients) if (c !== ws && c.key === key) c.close(); // une seule session par compte
      ws.user = a.name; ws.key = key;
      P.set(ws.id, { name: a.name, lvl: (a.save && a.save.level) || 1, x: 0, z: 0, ry: 0, zone: 0 });
      reply(ws, { t: 'auth', ok: true, name: a.name, token, save: a.save });
      for (const [id, s] of P) if (id !== ws.id) reply(ws, { ...s, t: 'state', id });
      all({ ...P.get(ws.id), t: 'state', id: ws.id }, ws);
    } else if (!ws.user) { return;
    } else if (m.t === 'save') {
      const d = m.data, prev = A[ws.key].save;
      if (!d || typeof d !== 'object' || !Number.isInteger(d.level) || d.level < 1 || d.level > 999) return;
      if (prev && d.level < prev.level) return reply(ws, { t: 'saved', ok: false }); // pas de régression
      A[ws.key].save = d; dirty = true; P.get(ws.id).lvl = d.level; reply(ws, { t: 'saved', ok: true });
    } else if (m.t === 'state') {
      const s = P.get(ws.id); Object.assign(s, { x: num(m.x, 120), z: num(m.z, 120), ry: num(m.ry, 7), zone: Math.round(num(m.zone, 200)) });
      all({ ...s, t: 'state', id: ws.id }, ws);
    } else if (m.t === 'chat') {
      const now = Date.now(); if (now - ws.lastChat < 500) return; ws.lastChat = now;
      const txt = clean(m.text, 200).trim(); if (txt) all({ t: 'chat', name: ws.user, text: txt });
    }
  });
  ws.on('close', () => { if (P.delete(ws.id)) all({ t: 'leave', id: ws.id }); });
});
console.log('Serveur OTADASHI prêt sur le port', process.env.PORT || 8080);
