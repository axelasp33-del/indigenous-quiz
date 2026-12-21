'use strict';
/**
 * 原住民知識題庫 — 站長 Face ID（WebAuthn 通行密鑰）登入，取代站長代碼/密碼。
 * 無資料庫：憑證公鑰存 HMAC 簽章 httpOnly cookie（365天），
 * challenge 簽章 cookie 2 分鐘，站長 session 12 小時。
 * 首次建立通行密鑰需一次性建立碼（env ADMIN_SETUP_HASH = 建立碼 SHA-256 hex），
 * 防止任何訪客自行註冊成站長；建立後登入只掃 Face ID，舊站長密碼已停用。
 * env ADMIN_WEBAUTHN_SECRET：cookie 簽章密鑰（未設定時一律拒絕，不用預設值）。
 *
 * GET  /api/admin-auth?action=status           -> {registered, session, rpId}
 * POST /api/admin-auth?action=register-options {setupCode}
 * POST /api/admin-auth?action=register-verify  {id,response:{clientDataJSON,attestationObject}}
 * POST /api/admin-auth?action=auth-options
 * POST /api/admin-auth?action=auth-verify      {id,response:{clientDataJSON,authenticatorData,signature}}
 * POST /api/admin-auth?action=logout
 */
const crypto = require('crypto');

const b64u = b => Buffer.from(b).toString('base64url');
const unb64u = s => Buffer.from(String(s || ''), 'base64url');
const CK = { cred: 'iq_admin_cred', chal: 'iq_admin_chal', sess: 'iq_admin_sess' };

function secret() {
  if (!process.env.ADMIN_WEBAUTHN_SECRET) return null;
  return crypto.createHash('sha256').update(process.env.ADMIN_WEBAUTHN_SECRET).digest();
}
function signPayload(obj) {
  const body = b64u(JSON.stringify(obj));
  const sig = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  return body + '.' + sig;
}
function verifyPayload(token) {
  try {
    if (!secret()) return null;
    const [body, sig] = String(token || '').split('.');
    if (!body || !sig) return null;
    const expect = crypto.createHmac('sha256', secret()).update(body).digest();
    const got = unb64u(sig);
    if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return null;
    const obj = JSON.parse(unb64u(body).toString('utf8'));
    if (obj.exp && Date.now() > obj.exp) return null;
    return obj;
  } catch { return null; }
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function setCk(res, name, value, maxAge) {
  const ck = `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
  const prev = res.getHeader('set-cookie');
  res.setHeader('set-cookie', prev ? [].concat(prev, ck) : ck);
}
function json(res, code, obj) {
  res.statusCode = code;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(obj));
}
function rpInfo(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(':')[0];
  const proto = host === 'localhost' ? 'http' : 'https';
  return { rpId: host, origin: proto + '://' + (req.headers.host || host) };
}
function getCredential(req) { return verifyPayload(cookies(req)[CK.cred]); }
function hasSession(req) {
  const s = verifyPayload(cookies(req)[CK.sess]);
  return !!(s && s.kind === 'admin');
}
function setupCodeOk(code) {
  const expect = String(process.env.ADMIN_SETUP_HASH || '').toLowerCase();
  if (!expect || !code) return false;
  const got = crypto.createHash('sha256').update(String(code).trim()).digest('hex');
  const a = Buffer.from(got), b = Buffer.from(expect);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---- minimal CBOR decoder (definite lengths) ----
function cborDecode(buf, off = 0) {
  const first = buf[off++];
  const major = first >> 5; let ai = first & 0x1f; let len;
  if (ai < 24) len = ai;
  else if (ai === 24) len = buf[off++];
  else if (ai === 25) { len = buf.readUInt16BE(off); off += 2; }
  else if (ai === 26) { len = buf.readUInt32BE(off); off += 4; }
  else if (ai === 27) { len = Number(buf.readBigUInt64BE(off)); off += 8; }
  else throw new Error('CBOR 不支援的長度格式');
  if (major === 0) return [len, off];
  if (major === 1) return [-1 - len, off];
  if (major === 2) return [buf.subarray(off, off + len), off + len];
  if (major === 3) return [buf.subarray(off, off + len).toString('utf8'), off + len];
  if (major === 4) { const a = []; for (let i = 0; i < len; i++) { const [v, n] = cborDecode(buf, off); a.push(v); off = n; } return [a, off]; }
  if (major === 5) { const m = new Map(); for (let i = 0; i < len; i++) { const [k, n1] = cborDecode(buf, off); const [v, n2] = cborDecode(buf, n1); m.set(k, v); off = n2; } return [m, off]; }
  if (major === 7) {
    if (ai === 20) return [false, off];
    if (ai === 21) return [true, off];
    if (ai === 22) return [null, off];
    return [len, off];
  }
  throw new Error('CBOR 不支援的 major type ' + major);
}
function coseToJwk(cose) {
  const kty = cose.get(1), alg = cose.get(3);
  if (kty === 2) {
    const crv = { 1: 'P-256', 2: 'P-384', 3: 'P-521' }[cose.get(-1)];
    if (!crv) throw new Error('不支援的 EC 曲線');
    return { alg, jwk: { kty: 'EC', crv, x: b64u(cose.get(-2)), y: b64u(cose.get(-3)) } };
  }
  if (kty === 3) return { alg, jwk: { kty: 'RSA', n: b64u(cose.get(-1)), e: b64u(cose.get(-2)) } };
  if (kty === 1) return { alg, jwk: { kty: 'OKP', crv: 'Ed25519', x: b64u(cose.get(-2)) } };
  throw new Error('不支援的金鑰類型 ' + kty);
}
function parseAuthData(buf) {
  if (buf.length < 37) throw new Error('authData 太短');
  const out = { rpIdHash: buf.subarray(0, 32), flags: buf[32], signCount: buf.readUInt32BE(33) };
  if (out.flags & 0x40) {
    let off = 37 + 16;
    const idLen = buf.readUInt16BE(off); off += 2;
    out.credId = buf.subarray(off, off + idLen); off += idLen;
    const [cose] = cborDecode(buf, off);
    out.cose = cose;
  }
  return out;
}
function checkClientData(cdBuf, expectType, expectChallenge, expectOrigin) {
  const cd = JSON.parse(cdBuf.toString('utf8'));
  if (cd.type !== expectType) throw new Error('clientData type 不符');
  if (cd.challenge !== expectChallenge) throw new Error('challenge 不符或已過期，請重試');
  if (cd.origin !== expectOrigin) throw new Error('origin 不符：' + cd.origin);
  return cd;
}
function checkAuthData(ad, rpId) {
  const expect = crypto.createHash('sha256').update(rpId).digest();
  if (!crypto.timingSafeEqual(Buffer.from(ad.rpIdHash), expect)) throw new Error('RP ID 不符');
  if (!(ad.flags & 0x01)) throw new Error('使用者未在場 (UP)');
  if (!(ad.flags & 0x04)) throw new Error('未做 Face ID/生物驗證 (UV)');
}
function verifySignature(cred, authData, clientDataJSON, signature) {
  const data = Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]);
  const key = crypto.createPublicKey({ key: cred.jwk, format: 'jwk' });
  const alg = cred.alg;
  if (alg === -7) return crypto.verify('sha256', data, { key, dsaEncoding: 'der' }, signature);
  if (alg === -35) return crypto.verify('sha384', data, { key, dsaEncoding: 'der' }, signature);
  if (alg === -36) return crypto.verify('sha512', data, { key, dsaEncoding: 'der' }, signature);
  if (alg === -257) return crypto.verify('sha256', data, key, signature);
  if (alg === -8) return crypto.verify(null, data, key, signature);
  throw new Error('不支援的簽章演算法 ' + alg);
}

async function body(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = ''; for await (const c of req) s += c;
  return JSON.parse(s || '{}');
}
function newChallenge(res, purpose) {
  const challenge = b64u(crypto.randomBytes(32));
  setCk(res, CK.chal, signPayload({ kind: 'chal', challenge, purpose, exp: Date.now() + 2 * 60 * 1000 }), 120);
  return challenge;
}
function takeChallenge(req, res, purpose) {
  const p = verifyPayload(cookies(req)[CK.chal]);
  setCk(res, CK.chal, '', 0);
  if (!p || p.kind !== 'chal' || p.purpose !== purpose) throw new Error('challenge 已過期，請重試');
  return p;
}
function issueSession(res) {
  setCk(res, CK.sess, signPayload({ kind: 'admin', exp: Date.now() + 12 * 3600 * 1000 }), 12 * 3600);
}

module.exports = async (req, res) => {
  const u = new URL(req.url, 'https://x');
  const action = u.searchParams.get('action');
  const { rpId, origin } = rpInfo(req);
  try {
    if (!secret()) return json(res, 503, { error: '站長 Face ID 尚未設定（缺 ADMIN_WEBAUTHN_SECRET）' });
    if (action === 'status') {
      return json(res, 200, { registered: !!getCredential(req), session: hasSession(req), rpId });
    }
    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    const b = await body(req);

    if (action === 'register-options') {
      if (!setupCodeOk(b.setupCode)) return json(res, 403, { error: '建立碼不正確' });
      const challenge = newChallenge(res, 'register');
      return json(res, 200, {
        challenge,
        rp: { id: rpId, name: '原住民知識題庫站長' },
        user: { id: b64u(Buffer.from('indigenous-admin')), name: '站長', displayName: '站長' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -8 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred', requireResidentKey: false },
        attestation: 'none', timeout: 120000,
      });
    }
    if (action === 'register-verify') {
      const chal = takeChallenge(req, res, 'register');
      const clientDataJSON = unb64u(b.response.clientDataJSON);
      checkClientData(clientDataJSON, 'webauthn.create', chal.challenge, origin);
      const [att] = cborDecode(unb64u(b.response.attestationObject));
      const ad = parseAuthData(att.get('authData'));
      checkAuthData(ad, rpId);
      if (!ad.credId || !ad.cose) throw new Error('未取得憑證公鑰');
      const { alg, jwk } = coseToJwk(ad.cose);
      const cred = { kind: 'cred', id: b64u(ad.credId), alg, jwk, created: Date.now(), exp: Date.now() + 365 * 86400 * 1000 };
      setCk(res, CK.cred, signPayload(cred), 365 * 86400);
      issueSession(res);
      return json(res, 200, { ok: true, registered: true });
    }
    if (action === 'logout') { setCk(res, CK.sess, '', 0); return json(res, 200, { ok: true }); }
    if (action === 'auth-options') {
      const cred = getCredential(req);
      if (!cred) return json(res, 409, { error: '尚未建立 Face ID 通行密鑰', needRegister: true });
      const challenge = newChallenge(res, 'entry');
      return json(res, 200, {
        challenge, rpId, timeout: 120000, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: cred.id }],
      });
    }
    if (action === 'auth-verify') {
      const chal = takeChallenge(req, res, 'entry');
      const cred = getCredential(req);
      if (!cred) return json(res, 409, { error: '尚未建立 Face ID 通行密鑰', needRegister: true });
      if (b.id !== cred.id) throw new Error('憑證不符');
      const clientDataJSON = unb64u(b.response.clientDataJSON);
      const authData = unb64u(b.response.authenticatorData);
      checkClientData(clientDataJSON, 'webauthn.get', chal.challenge, origin);
      checkAuthData(parseAuthData(authData), rpId);
      if (!verifySignature(cred, authData, clientDataJSON, unb64u(b.response.signature)))
        throw new Error('Face ID 簽章驗證失敗');
      issueSession(res);
      return json(res, 200, { ok: true });
    }
    return json(res, 400, { error: '未知 action' });
  } catch (e) {
    return json(res, 400, { error: String(e.message || e) });
  }
};
// record.js 共用：站長 session 檢查
module.exports.hasAdminSession = hasSession;
