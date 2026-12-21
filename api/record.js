'use strict';
/**
 * 原住民知識題庫 — 用戶紀錄同步 API（Vercel Serverless Function）
 *
 * 環境變數（擇一組）：
 *   KV_REST_API_URL / KV_REST_API_TOKEN            （Vercel KV）
 *   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN（Upstash Redis）
 * 無環境變數時一律回 { stored:false }，不報錯，前端改用 localStorage。
 *
 * POST /api/record  { user, record }            -> 儲存紀錄
 * POST /api/record  { action:'clear', user }    -> 清除單一用戶
 * POST /api/record  { action:'clearAll' }      -> 清除全部（站長 Face ID session）
 * GET  /api/record?user=@6$3小明                -> 取回該用戶紀錄
 * GET  /api/record?list=1                       -> 用戶摘要清單（站長後台）
 */

const { hasAdminSession } = require('./admin-auth'); // 站長 Face ID session（舊站長密碼已停用）
const USERS_KEY = 'iq:users';
const recordKey = user => 'iq:record:' + user;

function kvConfig() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? { url: url.replace(/\/$/, ''), token } : null;
}

async function redis(commands) {
  const cfg = kvConfig();
  if (!cfg) return null;
  const res = await fetch(cfg.url + '/pipeline', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + cfg.token, 'Content-Type': 'application/json' },
    body: JSON.stringify(commands),
  });
  if (!res.ok) throw new Error('Upstash REST ' + res.status);
  const data = await res.json();
  return data.map(d => (d && 'result' in d ? d.result : null));
}

function validUser(user) {
  return typeof user === 'string' && user.length >= 2 && user.length <= 40 &&
    (user === '__admin__' || /^@[1-9]\$\d{1,2}[一-鿿A-Za-z][一-鿿A-Za-z0-9_-]*$/.test(user));
}

function summarize(user, record) {
  const answers = record && record.answers ? Object.values(record.answers) : [];
  const correct = answers.filter(a => a && a.correct).length;
  return {
    user,
    total: answers.length,
    correct,
    wrong: answers.length - correct,
    rate: answers.length ? Math.round((correct / answers.length) * 100) : null,
    fav: record && Array.isArray(record.favorites) ? record.favorites.length : 0,
    updatedAt: (record && record.updatedAt) || 0,
  };
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const cfg = kvConfig();

  try {
    if (req.method === 'GET') {
      const url = new URL(req.url, 'http://localhost');
      if (url.searchParams.get('list') && !hasAdminSession(req)) {
        return res.status(401).json({ stored: false, error: '請先站長 Face ID 登入' });
      }
      if (!cfg) return res.status(200).json({ stored: false, record: null, users: [] });

      if (url.searchParams.get('list')) {
        const [members] = await redis([['SMEMBERS', USERS_KEY]]);
        const users = Array.isArray(members) ? members : [];
        if (!users.length) return res.status(200).json({ stored: true, users: [] });
        const values = await redis(users.map(u => ['GET', recordKey(u)]));
        const list = users.map((u, i) => {
          let record = null;
          try { record = values[i] ? JSON.parse(values[i]) : null; } catch (e) { /* 壞資料略過 */ }
          return summarize(u, record);
        });
        return res.status(200).json({ stored: true, users: list });
      }

      const user = url.searchParams.get('user') || '';
      if (!validUser(user)) return res.status(400).json({ stored: false, error: 'invalid user' });
      const [value] = await redis([['GET', recordKey(user)]]);
      let record = null;
      try { record = value ? JSON.parse(value) : null; } catch (e) { record = null; }
      return res.status(200).json({ stored: true, record });
    }

    if (req.method === 'POST') {
      let body = req.body;
      if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = null; } }
      if (!body || typeof body !== 'object') {
        return res.status(400).json({ stored: false, error: 'invalid body' });
      }
      if (body.action === 'clearAll' && !hasAdminSession(req)) {
        return res.status(401).json({ stored: false, error: '請先站長 Face ID 登入' });
      }
      if (!cfg) return res.status(200).json({ stored: false, reason: 'no-kv-env' });

      if (body.action === 'clearAll') {
        const [members] = await redis([['SMEMBERS', USERS_KEY]]);
        const users = Array.isArray(members) ? members : [];
        const commands = users.map(u => ['DEL', recordKey(u)]);
        commands.push(['DEL', USERS_KEY]);
        await redis(commands);
        return res.status(200).json({ stored: true, cleared: users.length });
      }

      const user = body.user;
      if (!validUser(user)) return res.status(400).json({ stored: false, error: 'invalid user' });

      if (body.action === 'clear') {
        await redis([['DEL', recordKey(user)], ['SREM', USERS_KEY, user]]);
        return res.status(200).json({ stored: true, cleared: user });
      }

      const record = body.record;
      if (!record || typeof record !== 'object' || typeof record.answers !== 'object') {
        return res.status(400).json({ stored: false, error: 'invalid record' });
      }
      const payload = JSON.stringify({
        answers: record.answers || {},
        favorites: Array.isArray(record.favorites) ? record.favorites.slice(0, 2000) : [],
        examHistory: Array.isArray(record.examHistory) ? record.examHistory.slice(0, 50) : [],
        updatedAt: record.updatedAt || Date.now(),
      });
      if (payload.length > 512 * 1024) {
        return res.status(413).json({ stored: false, error: 'record too large' });
      }
      await redis([['SET', recordKey(user), payload], ['SADD', USERS_KEY, user]]);
      return res.status(200).json({ stored: true });
    }

    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ stored: false, error: 'method not allowed' });
  } catch (err) {
    // KV 連不上時不讓前端壞掉：回 stored:false，前端保留 localStorage
    return res.status(200).json({ stored: false, error: String(err && err.message || err) });
  }
};
