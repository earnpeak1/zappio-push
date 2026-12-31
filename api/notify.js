const crypto = require('crypto');
const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const { getMessaging } = require('firebase-admin/messaging');

if (!getApps().length) {
  initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
}

const sign = s => crypto.createHmac('sha256', process.env.FIREBASE_SERVICE_ACCOUNT).update(s).digest('hex');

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
  if (req.method !== 'POST') return res.status(405).end();
  const b = req.body || {};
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
    if (!m.g) await ref.update({ st: me.noReceipt ? 1 : 2 });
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
    const { uid } = await getAuth().verifyIdToken(token);
    const db = getFirestore();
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
    let sent = 0;
    for (let i = 0; i < list.length; i += 500) sent += (await getMessaging().sendEach(list.slice(i, i + 500))).successCount;
    res.status(200).json({ sent });
  } catch (e) {
    console.error(e);
    res.status(500).end();
  }
};
