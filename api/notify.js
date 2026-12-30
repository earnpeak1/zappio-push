const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore } = require('firebase-admin/firestore');
const { getMessaging } = require('firebase-admin/messaging');

if (!getApps().length) {
  initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://earnpeak1.github.io');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).end();
  try {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    const { uid } = await getAuth().verifyIdToken(token);
    const db = getFirestore();
    const { msg, call } = req.body || {};
    const id = msg || call;
    if (typeof id !== 'string' || !id || id.includes('/')) return res.status(400).end();

    // Sirf wahi notification jayegi jis ka message/call sach mein is user ne banaya ho
    const ref = db.collection(msg ? 'messages' : 'calls').doc(id);
    const data = (await ref.get()).data();
    const fresh = data && data.at && Date.now() - data.at.toMillis() < 120000;
    if (!fresh || data.from !== uid) return res.status(403).end();
    if (data.notified) return res.status(200).json({ sent: 0 });
    await ref.update({ notified: true });

    const to = msg ? data.p.filter(x => x !== uid) : [call];
    if (!to.length) return res.status(200).json({ sent: 0 });
    const docs = await db.getAll(...to.map(x => db.collection('tokens').doc(x)));
    const tokens = docs.map(d => d.data() && d.data().t).filter(Boolean).slice(0, 500);
    if (!tokens.length) return res.status(200).json({ sent: 0 });

    const type = msg ? 'message' : data.video ? 'video' : 'audio';
    const out = await getMessaging().sendEachForMulticast({
      tokens,
      data: { type },
      android: { priority: 'high', ttl: msg ? 86400000 : 45000 }
    });
    res.status(200).json({ sent: out.successCount });
  } catch (e) {
    console.error(e);
    res.status(500).end();
  }
};
