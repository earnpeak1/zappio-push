const crypto = require('crypto');
const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore } = require('firebase-admin/firestore');

if (!getApps().length) {
  initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
}
const hash = s => crypto.createHmac('sha256', process.env.FIREBASE_SERVICE_ACCOUNT).update(s).digest('hex');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://earnpeak1.github.io');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).end();
  const fail = (code, error) => res.status(code).json({ error });
  try {
    const b = req.body || {};
    // Phone bot picks up waiting messages
    if (b.bot) {
      if (!process.env.BOT_KEY || b.bot !== process.env.BOT_KEY) return fail(403, 'Wrong key');
      const q = await getFirestore().collection('otpq').limit(10).get();
      await Promise.all(q.docs.map(d => d.ref.delete()));
      return res.status(200).json({ list: q.docs.map(d => d.data()).filter(m => Date.now() - m.at < 300000) });
    }
    const phone = String(b.phone || '');
    if (!/^923\d{9}$/.test(phone)) return fail(400, 'Enter a valid Pakistani mobile number');
    const db = getFirestore(), ref = db.collection('otp').doc(phone);
    const now = Date.now(), day = new Date(now).toISOString().slice(0, 10);

    if (!b.code) {
      const code = String(crypto.randomInt(100000, 1000000));
      const all = db.collection('otp').doc('_day');
      const error = await db.runTransaction(async t => {
        const o = (await t.get(ref)).data() || {}, g = (await t.get(all)).data() || {};
        const n = o.day === day ? o.n : 0, total = g.day === day ? g.n : 0;
        if (now - (o.sent || 0) < 60000) return 'Please wait one minute before asking again';
        if (n >= 5 || total >= 100) return 'Code limit reached. Try again tomorrow';
        t.set(ref, { hash: hash(phone + code), exp: now + 300000, tries: 0, sent: now, day, n: n + 1 });
        t.set(all, { day, n: total + 1 });
        return '';
      });
      if (error) return fail(429, error);
      await db.collection('otpq').doc(phone).set({ phone, at: now, text: `Zappio: your code is ${code}. It expires in 5 minutes. Do not share it.` });
      return res.status(200).json({ ok: true });
    }

    const good = await db.runTransaction(async t => {
      const o = (await t.get(ref)).data();
      if (!o || !o.hash || now > o.exp || o.tries >= 5) return false;
      const ok = o.hash === hash(phone + String(b.code));
      t.update(ref, ok ? { hash: '' } : { tries: o.tries + 1 });
      return ok;
    });
    if (!good) return fail(403, 'Wrong or expired code');
    const auth = getAuth(), phoneNumber = '+' + phone;
    let user;
    try { user = await auth.getUserByPhoneNumber(phoneNumber); }
    catch (e) {
      if (e.code !== 'auth/user-not-found') throw e;
      user = await auth.createUser({ phoneNumber, displayName: String(b.name || '').trim().slice(0, 30) || 'Zappio user' });
    }
    res.status(200).json({ token: await auth.createCustomToken(user.uid) });
  } catch (e) {
    console.error(e);
    fail(500, 'Server error');
  }
};
