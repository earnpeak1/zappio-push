const crypto = require('crypto');
const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const { getMessaging } = require('firebase-admin/messaging');

if (!getApps().length) {
  initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
}

// Only our own project's key: never take it from the request
const API_KEY = 'AIzaSyCHMR5QJ6d9IXjBJ3tx101b_9Tuj8-JIIw';

// TEST: in accounts ko Android system khud notification dikhata hai (apna number ya email likhein)
const SYSTEM_NOTIFY = ['umardrazofficial14@gmail.com'];

const sign = s => crypto.createHmac('sha256', process.env.FIREBASE_SERVICE_ACCOUNT).update(s).digest('hex');

const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const hash = (p, salt) => crypto.scryptSync(String(p), salt, 32).toString('hex');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://earnpeak1.github.io');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(204).end();
  const q = req.query || {};
  // Sender photo (only through the signed notification link)
  if (req.method === 'GET' && q.dp && q.s === sign('dp:' + q.dp)) {
    const u = (await getFirestore().collection('users').doc(String(q.dp)).get()).data();
    const m = /^data:(image\/\w+);base64,(.+)$/.exec((u && u.dp) || '');
    if (!m) return res.status(404).end();
    res.setHeader('Content-Type', m[1]);
    return res.status(200).send(Buffer.from(m[2], 'base64'));
  }
  // Two-step reset link from email
  if (req.method === 'GET' && q.reset && q.oobCode) {
    const email = (await getAuth().getUser(String(q.reset))).email;
    const x = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithEmailLink?key=' + API_KEY,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, oobCode: q.oobCode }) });
    const who = await x.json();
    if (!x.ok || who.localId !== q.reset) return res.status(403).send('Link expired. Request a new one.');
    const tref = getFirestore().collection('tfa').doc(who.localId), saved = (await tref.get()).data();
    if (saved?.email && saved.email !== String(email).toLowerCase()) return res.status(403).send('This is not the recovery email.');
    await tref.delete();
    return res.status(200).send('Two-step verification is off. Open Zappio and tap Check again.');
  }
  if (req.method !== 'POST') return res.status(405).end();
  const b = req.body || {};
  // Login with phone number when the account uses a real email (password checked first)
  if (b.plogin) {
    const found = await getFirestore().collection('users').where('phone', '==', String(b.plogin)).limit(5).get();
    for (const d of found.docs) {
      const email = (await getAuth().getUser(d.id).catch(() => null))?.email;
      if (!email) continue;
      const x = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + API_KEY,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password: String(b.password || '') }) });
      if (x.ok) return res.status(200).json({ email });
    }
    return res.status(403).json({});
  }
  // Decline a call from the notification or full screen
  if (b.decline) {
    const ref = getFirestore().collection('calls').doc(String(b.decline));
    const c = (await ref.get()).data();
    if (!c || !c.at || b.k !== sign('call:' + b.decline + ':' + c.at.toMillis())) return res.status(403).end();
    await ref.delete();
    return res.status(200).end();
  }
  // Reply / Mark as read from the notification
  if (b.act) {
    const db = getFirestore(), u = String(b.u), id = String(b.id);
    if (b.k !== sign('act:' + id + ':' + u)) return res.status(403).end();
    const ref = db.collection('messages').doc(id), m = (await ref.get()).data();
    if (!m || !m.p.includes(u) || Date.now() - m.at.toMillis() > 86400000) return res.status(403).end();
    const me = (await db.collection('users').doc(u).get()).data() || {};
    if (!m.g) await ref.update({ st: me.noReceipt ? 3 : 2 });
    const text = String(b.text || '').trim().slice(0, 2000);
    if (b.act !== 'reply' || !text) return res.status(200).end();
    let to = m.from, p = [u, m.from];
    if (m.g) {
      const g = (await db.collection('groups').doc(m.to).get()).data();
      if (!g || !g.members.includes(u) || (g.type === 'community' && g.owner !== u && !(g.admins || []).includes(u))) return res.status(403).end();
      to = m.to; p = g.members;
    } else {
      const o = (await db.collection('users').doc(m.from).get()).data() || {};
      if ((o.blocked || []).includes(u)) return res.status(403).end();
    }
    const nref = db.collection('messages').doc();
    await nref.set({ p, from: u, to, text, img: '', st: 0, at: FieldValue.serverTimestamp(), ...(m.g && { g: true, n: me.name || 'User' }) });
    // notify the other side about this reply
    const t = await db.getAll(...p.filter(x => x !== u).slice(0, 500).map(x => db.collection('tokens').doc(x)));
    const list = t.filter(d => d.data() && d.data().t).map(d => ({ token: d.data().t, android: { priority: 'high' },
      data: { type: 'message', title: String(me.name || 'Zappio user'), body: text.slice(0, 300), dp: '', mid: nref.id, u: d.id, k: sign('act:' + nref.id + ':' + d.id) } }));
    if (list.length) await getMessaging().sendEach(list);
    return res.status(200).end();
  }
  try {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    const who = await getAuth().verifyIdToken(token);
    const { uid } = who;
    const db = getFirestore();
    if (b.tfa) {
      const ref = db.collection('tfa').doc(uid), d = (await ref.get()).data();
      const known = !!(d && b.token && d.devices.includes(sha(b.token)));
      const fail = (code, error) => res.status(code).json({ error });
      const pass = list => [...new Set([...(list || []), who.auth_time])].slice(-10);
      if (b.tfa === 'status') {
        if (known) await ref.update({ ok: pass(d.ok) });
        return res.status(200).json({ on: !!d, ok: known });
      }
      if (b.tfa === 'check') {
        const out = await db.runTransaction(async t => {
          const c = (await t.get(ref)).data();
          if (!c) return [200, { token: '' }];
          if (c.until > Date.now()) return [429, { error: 'Too many tries. Wait 15 minutes' }];
          if (hash(b.pass, c.salt) !== c.hash) {
            const fails = (c.fails || 0) + 1;
            t.update(ref, fails >= 5 ? { fails: 0, until: Date.now() + 900000 } : { fails });
            return [403, { error: 'Wrong 2-step password' }];
          }
          const token = crypto.randomBytes(24).toString('hex');
          t.update(ref, { fails: 0, devices: [...c.devices, sha(token)].slice(-10), ok: pass(c.ok) });
          return [200, { token }];
        });
        return res.status(out[0]).json(out[1]);
      }
      // change or turn off: login password just entered, and this device already passed
      if (Date.now() / 1000 - who.auth_time > 300) return fail(403, 'Enter your login password again');
      if (d && !known) return fail(403, 'Log out, log in with the 2-step password, then retry');
      if (b.tfa === 'off') { await ref.delete(); return res.status(200).json({}); }
      if (b.tfa !== 'set' || String(b.pass || '').length < 6) return fail(400, 'Password too short');
      const mail = who.email || '';
      if (mail.endsWith('@phone.zappio.app')) {
        if (!/^\S+@\S+\.\S+$/.test(b.email || '')) return fail(400, 'Enter a real email');
        try { await getAuth().updateUser(uid, { email: b.email }); }
        catch (e) { return fail(400, 'This email cannot be used'); }
        await db.collection('users').doc(uid).set({ phone: mail.split('@')[0] }, { merge: true });
      }
      const salt = crypto.randomBytes(16).toString('hex'), token = crypto.randomBytes(24).toString('hex');
      await ref.set({ salt, hash: hash(b.pass, salt), devices: [sha(token)], fails: 0, ok: [who.auth_time], email: (await getAuth().getUser(uid)).email });
      return res.status(200).json({ token });
    }
    // Call server password only for signed-in users (from Vercel env variables)
    if (req.body && req.body.ice) {
      const c = { username: process.env.TURN_USER, credential: process.env.TURN_PASS };
      return res.status(200).json(c.username && c.credential ? c : {});
    }
    const { msg, call } = req.body || {};
    const id = msg || call;
    if (typeof id !== 'string' || !id || id.includes('/')) return res.status(400).end();

    // Notify only for a message or call that this user really created
    const ref = db.collection(msg ? 'messages' : 'calls').doc(id);
    const data = (await ref.get()).data();
    const fresh = data && data.at && Date.now() - data.at.toMillis() < 120000;
    if (!fresh || data.from !== uid) return res.status(403).end();
    if (data.notified) return res.status(200).json({ sent: 0 });
    await ref.update({ notified: true });
    if (call) {
      const r = (await db.collection('users').doc(call).get()).data() || {};
      if ((r.noCall || []).includes(uid)) return res.status(200).json({ sent: 0 });
    }

    const to = msg ? data.p.filter(x => x !== uid) : [call];
    if (!to.length) return res.status(200).json({ sent: 0 });
    const docs = await db.getAll(...to.map(x => db.collection('tokens').doc(x)));
    const owners = docs.filter(d => d.data() && d.data().t).map(d => d.id);
    const tokens = docs.map(d => d.data() && d.data().t).filter(Boolean);
    if (!tokens.length) return res.status(200).json({ sent: 0 });

    const type = msg ? 'message' : data.video ? 'video' : 'audio';
    const user = (await db.collection('users').doc(uid).get()).data() || {};
    let title = user.name || 'Zappio user';
    let body = msg ? data.text || (data.aud ? 'Voice note' : 'Photo') : '';
    if (msg && data.g) {
      const g = (await db.collection('groups').doc(data.to).get()).data() || {};
      body = title + ': ' + body;
      title = g.name || 'Group';
    }
    const noDp = user.dpNone || to.some(x => (user.hideDp || []).includes(x));
    const list = tokens.map((t, i) => ({
      token: t,
      data: {
        type,
        ...(msg && { mid: id, u: owners[i], k: sign('act:' + id + ':' + owners[i]) }),
        title: String(title).slice(0, 80),
        body: String(body).slice(0, 300),
        dp: noDp ? '' : `https://${req.headers.host}/api/notify?dp=${uid}&s=${sign('dp:' + uid)}`,
        ...(call && { id: call, k: sign('call:' + call + ':' + data.at.toMillis()) })
      },
      android: { priority: 'high', ttl: msg ? 86400000 : 45000 }
    }));
    if (msg) {
      const found = (await getAuth().getUsers(owners.slice(0, 100).map(x => ({ uid: x })))).users;
      console.log('to', found.map(x => x.email).join());
      const test = found.filter(x => SYSTEM_NOTIFY.includes(String(x.email || '').replace('@phone.zappio.app', ''))).map(x => x.uid);
      list.forEach((m, i) => {
        if (!test.includes(owners[i])) return;
        m.android.notification = { title: m.data.title, body: m.data.body || 'New message', sound: 'default', tag: m.data.title };
        console.log('system notification on');
      });
    }
    let sent = 0;
    for (let i = 0; i < list.length; i += 500) {
      const r = await getMessaging().sendEach(list.slice(i, i + 500));
      r.responses.forEach(x => x.error && console.error('push failed', x.error.code, x.error.message));
      sent += r.successCount;
    }
    console.log('push', type, 'sent', sent, 'of', list.length, 'system', list.filter(m => m.android.notification).length);
    res.status(200).json({ sent });
  } catch (e) {
    console.error(e);
    res.status(500).end();
  }
};
