'use strict';
/* 热血王城 - 轻量游戏服务器 (零依赖 Node)
   - HTTP 静态托管同目录文件 (index.html 即游戏页)
   - WebSocket 全服中继: 全服一个服(内部固定房间 main), 位置/聊天/播报/交易/组队/行会 全部转发
   - 内存占用小 (单进程, 无数据库), 适合 2核2G 小服务器
   环境变量: PORT (默认 8765), HOST (默认 0.0.0.0)
*/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '8765', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ROOT = __dirname;
const SERVER_VER = 'v20261213-99'; // 与客户端 GAME_VER / version.txt 保持一致
/* v62 稳定性: 任何单个坏消息/坏存档/坏帧不许拖死全服。所有异常写 server-error.log(带时间戳堆栈),
   进程只在收到 SIGTERM/SIGINT(部署停服)时干净退出并落盘; 崩溃退出由 start.sh 守护自动拉起。 */
const ERR_LOG = path.join(ROOT, 'server-error.log');
function logErr(tag, e) {
  const line = '[' + new Date().toISOString() + '] ' + tag + ' ' + ((e && e.stack) || e) + '\n';
  try { fs.appendFileSync(ERR_LOG, line); } catch (_) {}
  try { console.error(line.trim()); } catch (_) {}
}
process.on('uncaughtException', (e) => { logErr('uncaughtException', e); });
process.on('unhandledRejection', (e) => { logErr('unhandledRejection', e); });
const MIME = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.json':'application/json; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.webp':'image/webp', '.md':'text/plain; charset=utf-8', '.txt':'text/plain; charset=utf-8', '.sh':'text/plain; charset=utf-8' };

/* ---------- 角色存档: saves.json 落盘 (按昵称), 同昵称再进直接恢复 ---------- */
const SAVE_FILE = path.join(ROOT, 'saves.json');
let saves = {};
try { const raw = fs.readFileSync(SAVE_FILE, 'utf8'); const d = JSON.parse(raw);
  if (d && typeof d === 'object' && !Array.isArray(d)) { for (const k of Object.keys(d)) if (d[k] && typeof d[k] === 'object' && !Array.isArray(d[k])) saves[k] = d[k]; }
  else logErr('saves.json 结构异常, 已按空存档启动(原文件未动)', new Error(typeof d));
} catch (e) { saves = {}; if (e.code !== 'ENOENT') logErr('saves.json 读取失败, 按空存档启动', e); }
let saveDirty = false, saveWriteTimer = null;
function flushSaves() {
  if (!saveDirty) return; saveDirty = false;
  try { fs.writeFileSync(SAVE_FILE + '.tmp', JSON.stringify(saves)); fs.renameSync(SAVE_FILE + '.tmp', SAVE_FILE); }
  catch (e) { saveDirty = true; logErr('flushSaves', e); }
}
function markSaveDirty() {
  saveDirty = true;
  if (!saveWriteTimer) saveWriteTimer = setTimeout(() => { saveWriteTimer = null; flushSaves(); }, 800);
}
setInterval(() => { try { flushSaves(); } catch (e) { logErr('flushSaves timer', e); } }, 5000);


/* ---------- v73 账号体系: accounts.json 与 saves.json 分开落盘 ----------
   密码只存 scrypt 加盐哈希, 绝不明文/不进日志。accounts.json 不在静态白名单内, 外部访问 403;
   部署包不含此文件, 解压须排除(同 saves.json)。结构:
   { accounts:{账号:{salt,hash,chars:[角色名],createdAt}}, charOwner:{角色名:账号} }
   老角色(无 owner)首次被已登录账号 join 时绑定认领; 绑定后他人不能登/peek/覆盖。 */
const ACCT_FILE = path.join(ROOT, 'accounts.json');
let acctDB = { accounts: {}, charOwner: {} };
try { const raw = fs.readFileSync(ACCT_FILE, 'utf8'); const d = JSON.parse(raw);
  if (d && typeof d === 'object' && d.accounts && typeof d.accounts === 'object' && d.charOwner && typeof d.charOwner === 'object') acctDB = d;
  else logErr('accounts.json 结构异常, 已按空账号库启动(原文件未动)', new Error(typeof d));
} catch (e) { if (e.code !== 'ENOENT') logErr('accounts.json 读取失败, 按空账号库启动', e); }
function flushAccounts() {
  try { fs.writeFileSync(ACCT_FILE + '.tmp', JSON.stringify(acctDB), { mode: 0o600 }); fs.renameSync(ACCT_FILE + '.tmp', ACCT_FILE); }
  catch (e) { logErr('flushAccounts', e); }
}
function hashPass(pass, salt) { return crypto.scryptSync(String(pass), salt, 64).toString('hex'); }
function verifyPass(pass, rec) {
  try { const h = Buffer.from(hashPass(pass, rec.salt), 'hex'), orig = Buffer.from(rec.hash, 'hex');
    return h.length === orig.length && crypto.timingSafeEqual(h, orig); } catch (e) { return false; }
}
const sessions = new Map(); // token -> {acct, exp}
function newSession(acct) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { acct, exp: Date.now() + 7 * 24 * 3600 * 1000 });
  return token;
}
function sessionAcct(token) {
  if (!token || typeof token !== 'string') return null;
  const ss = sessions.get(token);
  if (!ss) return null;
  if (ss.exp < Date.now()) { sessions.delete(token); return null; }
  return ss.acct;
}
const authFails = new Map(); // 账号 -> {n, lockUntil} 连续错5次锁5分钟
function authLocked(acct) { const f = authFails.get(acct); return f && f.lockUntil > Date.now() ? Math.ceil((f.lockUntil - Date.now()) / 1000) : 0; }
function authFail(acct) {
  const f = authFails.get(acct) || { n: 0, lockUntil: 0 };
  f.n++; if (f.n >= 5) { f.lockUntil = Date.now() + 5 * 60 * 1000; f.n = 0; }
  authFails.set(acct, f);
}
function logAuth(transport, mode, acct, result) { // v74 auth 诊断日志: 只记通道/模式/账号/结果码, 绝不记密码/token
  try { console.log('[auth] ' + new Date().toISOString() + ' via=' + transport + ' mode=' + mode + ' acct=' + acct + ' result=' + result); } catch (e) {}
}
function validAcct(a) { return typeof a === 'string' && a.length >= 3 && a.length <= 20 && /^[\w\u4e00-\u9fa5-]+$/.test(a); }
function acctCharsPayload(acct) {
  const rec = acctDB.accounts[acct]; if (!rec) return [];
  return (rec.chars || []).map(nm => ({ name: nm, save: saves[nm] || null }));
}
function bindChar(acct, name) {
  acctDB.charOwner[name] = acct;
  const rec = acctDB.accounts[acct];
  if (rec && !rec.chars.includes(name)) rec.chars.push(name);
  flushAccounts();
}

/* ---------- v61 BOSS刷新全服权威状态: boss-state.json 落盘, 服务器重启不丢 ----------
   旧漏洞: 冷却只存击杀者个人存档且有人在线时不落盘, 刷新重登 BOSS 立刻复活。
   现在: 击杀上报/存档上报都 merge 取最晚时间戳落盘; 客户端进图核对取最晚; 到期才许清。 */
const BOSS_FILE = path.join(ROOT, 'boss-state.json');
let bossState = { boss: {}, wb: 0 };
try { const raw = fs.readFileSync(BOSS_FILE, 'utf8'); const d = JSON.parse(raw);
  if (d && typeof d === 'object' && !Array.isArray(d)) {
    const boss = {};
    if (d.boss && typeof d.boss === 'object') for (const k of Object.keys(d.boss)) { const v = +d.boss[k]; const mi=parseInt(k,10); if (mi>=0&&mi<16&&isFinite(v) && v > 0) boss[mi] = v; }
    bossState = { boss, wb: isFinite(+d.wb) && +d.wb > 0 ? +d.wb : 0 };
  }
} catch (e) { if (e.code !== 'ENOENT') logErr('boss-state.json 读取失败, 按空状态启动', e); }
function flushBossState() {
  try { fs.writeFileSync(BOSS_FILE + '.tmp', JSON.stringify(bossState)); fs.renameSync(BOSS_FILE + '.tmp', BOSS_FILE); } catch (e) { logErr('flushBossState', e); }
}
function mergeBossState(boss, wb) {
  const now = Date.now(); let changed = false;
  if (boss && typeof boss === 'object' && !Array.isArray(boss)) for (const k of Object.keys(boss)) {
    const mi = parseInt(k, 10), v = +boss[k];
    if (!(mi >= 0 && mi < 16) || !isFinite(v)) continue;
    const capped = Math.min(v, now + 2760 * 1000); // 地图BOSS最长45分钟, 防伪造超长冷却
    if (capped > now && capped > (bossState.boss[mi] || 0)) { bossState.boss[mi] = capped; changed = true; }
  }
  const w = +wb;
  if (isFinite(w) && w > now) { const capped = Math.min(w, now + 3660 * 1000);
    if (capped > (bossState.wb || 0)) { bossState.wb = capped; changed = true; } }
  if (changed) flushBossState();
  return changed;
}
function bossStateMsg() {
  const now = Date.now(), boss = {};
  for (const k of Object.keys(bossState.boss)) if (bossState.boss[k] > now) boss[k] = bossState.boss[k];
  return { t: 'bossstate', boss, wb: bossState.wb > now ? bossState.wb : 0 };
}

const server = http.createServer((req, res) => {
  try {
    let u = decodeURIComponent((req.url || '/').split('?')[0]);
    if (u === '/' || u === '') u = '/index.html';
    const fp = path.normalize(path.join(ROOT, u));
    if (!fp.startsWith(ROOT)) { res.writeHead(403); return res.end('forbidden'); }
    // 静态白名单: 只放行游戏页/版本号/图片素材。saves.json(全服存档)/server.js/脚本/配置绝不对外,
    // 存档只经 WebSocket 按昵称回给本人 —— 旧版任意文件可下载, /saves.json 会泄露所有玩家数据。
    if (u === '/api/auth') { // v74 HTTP 账号接口兜底: 手机/微信内置浏览器 WS 升级常被拦或超时, 同域名同端口 POST 直达
      if (req.method !== 'POST') { res.writeHead(405, { 'Content-Type': 'application/json' }); return res.end('{"t":"autherr","code":"method","msg":"method not allowed"}'); }
      let body = '';
      req.on('data', (c) => { body += c; if (body.length > 16384) req.destroy(); });
      req.on('end', () => {
        try {
          const msg = JSON.parse(body || '{}');
          if (!['auth', 'resume', 'peek', 'changepass'].includes(msg.t)) { res.writeHead(400, { 'Content-Type': 'application/json' }); return res.end('{"t":"autherr","code":"badreq","msg":"bad request"}'); }
          const out = authReply(msg, null, 'http');
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify(out.reply));
        } catch (e) { logErr('api/auth', e); try { res.writeHead(500, { 'Content-Type': 'application/json' }); res.end('{"t":"autherr","code":"server","msg":"服务器忙，请重试"}'); } catch (_) {} }
      });
      return;
    }
    if (u === '/api/save') { // v82 关页/切后台 sendBeacon 补存: 同一套账号绑定+防回滚判定(转数优先)
      if (req.method !== 'POST') { res.writeHead(405); return res.end('method'); }
      let body = '';
      req.on('data', (c) => { body += c; if (body.length > 300000) req.destroy(); });
      req.on('end', () => {
        try {
          const msg = JSON.parse(body || '{}');
          const acct = sessionAcct(msg.token);
          const name = String(msg.name || '').slice(0, 32);
          const d = msg.data;
          if (!acct || !name || acctDB.charOwner[name] !== acct || !d || typeof d !== 'object' || Array.isArray(d)) { res.writeHead(403); return res.end('forbidden'); }
          d.name = name;
          if (JSON.stringify(d).length > 262144) { res.writeHead(413); return res.end('too large'); }
          if (saveRegression(saves[name], d)) { console.log('[save] beacon reject regression', name, 'old reb', (saves[name]||{}).rebirth||0, '-> new reb', d.rebirth||0); res.writeHead(409); return res.end('regression'); }
          saves[name] = d; markSaveDirty(); flushSaves();
          res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ t: 'saveok', savedAt: d.savedAt || 0 }));
        } catch (e) { logErr('api/save', e); try { res.writeHead(500); res.end('err'); } catch (_) {} }
      });
      return;
    }
    const ext0 = path.extname(fp).toLowerCase();
    const pub = u === '/index.html' || u === '/version.txt' ||
      (u.startsWith('/assets/') && ['.webp', '.png', '.jpg', '.jpeg', '.gif'].includes(ext0));
    if (!pub) { res.writeHead(403); return res.end('forbidden'); }
    fs.readFile(fp, (err, data) => {
      try {
      if (err) { res.writeHead(404); return res.end('not found'); }
      const ext = path.extname(fp).toLowerCase();
      // HTML 和 version.txt 绝不缓存: iOS Safari 缓存旧版页面是"看不到玩家"的常见原因之一
      const cc = (ext === '.html' || u === '/version.txt') ? 'no-store, must-revalidate' : 'no-cache';
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': cc });
      res.end(data);
      } catch (e) { logErr('http readFile', e); try { res.writeHead(500); res.end('err'); } catch (_) {} }
    });
  } catch (e) { logErr('http handler', e); try { res.writeHead(500); res.end('err'); } catch (_) {} }
});

/* ---------- minimal WebSocket (RFC6455, text frames) ---------- */
const clients = new Set(); // {ws, id, name, room, alive}
function wsAccept(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function wsSend(ws, str) {
  if (ws.destroyed) return;
  const payload = Buffer.from(str, 'utf8');
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  head[0] = 0x81;
  try { ws.write(Buffer.concat([head, payload])); } catch (e) {}
}
function broadcastRoom(room, obj, except) {
  let s; try { s = JSON.stringify(obj); } catch (e) { logErr('broadcastRoom stringify', e); return; }
  for (const c of clients) if (c.room === room && c !== except) wsSend(c.ws, s);
}
function broadcastAll(obj, except) {
  let s; try { s = JSON.stringify(obj); } catch (e) { logErr('broadcastAll stringify', e); return; }
  for (const c of clients) if (c !== except) wsSend(c.ws, s);
}
function roomPeers(room) {
  const list = [];
  for (const c of clients) if (c.room === room) list.push(c.id);
  return list;
}
function roomHost(room) { const p = roomPeers(room); return p.length ? p.sort()[0] : null; }
function sendPeers(room) {
  broadcastRoom(room, { t: 'peers', list: roomPeers(room), host: roomHost(room) });
  // also send to everyone incl. trigger handled by caller if needed
}

server.on('upgrade', (req, socket) => {
  try {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
  try { socket.setNoDelay(true); socket.setKeepAlive(true, 20000); } catch (e) {} // 关 Nagle 降延迟; TCP 保活防 NAT/反代静默回收长连接
  const client = { ws: socket, id: null, name: '', room: '', alive: true, joined: false, rejected: false, px: null, lastSeen: Date.now(), drop: null, acct: null };
  clients.add(client);
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    try {
    if (buf.length + chunk.length > 1048576) { logErr('ws frame too large, drop client', new Error(buf.length + chunk.length)); client.drop && client.drop(); return; }
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0, op = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if (!isFinite(len) || len < 0 || len > 1048576) { logErr('ws bad frame len, drop client', new Error(len)); client.drop && client.drop(); return; }
      const maskOff = off; if (masked) off += 4;
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      if (masked) { const m = buf.slice(maskOff, maskOff + 4); const p = Buffer.alloc(len); for (let i = 0; i < len; i++) p[i] = payload[i] ^ m[i % 4]; payload = p; }
      buf = buf.slice(off + len);
      if (op === 0x8) { socket.end(); return; }
      if (op === 0x9) { const h = Buffer.from([0x8a, 0]); try { socket.write(h); } catch (e) {} continue; }
      if (op !== 0x1 && op !== 0x0) continue;
      if (!fin) continue; // game messages are small; ignore fragmented
      let msg; try { msg = JSON.parse(payload.toString('utf8')); } catch (e) { continue; }
      client.lastSeen = Date.now();
      try { handle(client, msg); } catch (e) { logErr('handle ' + (msg && msg.t), e); }
    }
    } catch (e) { logErr('ws data', e); }
  });
  const cleanup = () => {
    try {
    if (!clients.has(client)) return;
    clients.delete(client);
    try { socket.end(); } catch (e) {} // 半开 socket 补完关闭, 防幽灵连接占名
    if (client.room && client.id) {
      broadcastRoom(client.room, { t: 'leave', id: client.id, name: client.name });
      broadcastRoom(client.room, { t: 'sys', ch: 'sys', text: '【系统】' + client.name + ' 离开了游戏' });
      sendPeers(client.room);
    }
    } catch (e) { logErr('cleanup', e); }
  };
  client.drop = () => { try { socket.destroy(); } catch (e) {} cleanup(); };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
  socket.on('end', cleanup); // upgrade 的 socket 是半开的: 对端关写端只触发 end, 不监听就会留幽灵玩家(占名/假在线)
  } catch (e) { logErr('upgrade', e); try { socket.destroy(); } catch (_) {} }
});

function playerSnapshots(room, except) {
  const list = [];
  for (const c of clients) if (c.room === room && c.joined && c !== except && c.px) list.push(c.px);
  return list;
}

/* v72 存档进度分(与客户端同公式): 有效等级为主。拒绝明显倒退的覆盖保存,
   防新设备离线误建 Lv.1 同名新档连上后把服务端高等级老档冲掉。 */
function saveEffLv(d) { return ((d && d.rebirth) || 0) * 170 + ((d && d.lv) || 1); }
function saveScore(d) { if (!d) return 0; return saveEffLv(d) * 100000 + (d.kills || 0) * 5 + (d.bossKills || 0) * 50 + (d.maxPlus || 0) * 100; }
function saveRegression(oldD, newD) {
  if (!oldD) return false;
  /* v82 转数绝对优先: 1转204级与2转34级有效等级同为374, 旧判定只比有效等级,
     低转数旧档(旧页面/另一设备自动存档)能把刚转生的高转数新档覆盖回去。
     现在低转数永不覆盖高转数; 高转数是合法跃迁, 有效等级相近/略低也接受。 */
  if ((newD.rebirth || 0) < (oldD.rebirth || 0)) return true;
  if ((newD.rebirth || 0) > (oldD.rebirth || 0)) return false;
  if (saveEffLv(newD) < saveEffLv(oldD)) return true; // 同转数等级倒退
  if (oldD.cls && newD.cls && oldD.cls !== newD.cls && saveEffLv(oldD) >= saveEffLv(newD)) return true; // 职业变了且等级不更高: 误建新号
  if ((oldD.kills || 0) > 100 && (newD.kills || 0) < (oldD.kills || 0) * 0.5) return true; // 击杀腰斩
  return false;
}
/* v74 账号消息统一处理: WS 与 HTTP /api/auth 共用。返回 {reply, acct}。
   curAcct 为 WS 连接已登录账号(HTTP 无连接状态, 靠 token)。 */
function authReply(msg, curAcct, transport) {
  if (msg.t === 'auth') {
    const acct = String(msg.acct || '').trim(), pass = String(msg.pass || '');
    const err = (code, text) => { logAuth(transport, msg.mode || 'login', acct, code); return { reply: { t: 'autherr', code, msg: text }, acct: null }; };
    if (!validAcct(acct)) return err('badacct', '账号需 3-20 位（字母/数字/下划线/中文）');
    if (!pass) return err('nopass', '请先填密码');
    if (pass.length < 6 || pass.length > 64) return err('badpass', '密码需 6-64 位');
    if (msg.mode === 'register') {
      if (acctDB.accounts[acct]) return err('exists', '这个账号已被注册，换一个或直接登录');
      const salt = crypto.randomBytes(16).toString('hex');
      acctDB.accounts[acct] = { salt, hash: hashPass(pass, salt), chars: [], createdAt: Date.now() };
      flushAccounts();
      logAuth(transport, 'register', acct, 'ok');
      return { reply: { t: 'authok', acct, token: newSession(acct), chars: [], registered: true }, acct };
    }
    const lockSec = authLocked(acct);
    if (lockSec) return err('locked', '密码错误次数过多，已锁定，请 ' + lockSec + ' 秒后再试');
    const rec = acctDB.accounts[acct];
    if (!rec) { authFail(acct); return err('noacct', '账号不存在，先点「注册新账号」'); }
    if (!verifyPass(pass, rec)) { authFail(acct); return err('wrong', '密码不对，再检查一下'); }
    authFails.delete(acct);
    logAuth(transport, 'login', acct, 'ok');
    return { reply: { t: 'authok', acct, token: newSession(acct), chars: acctCharsPayload(acct) }, acct };
  }
  if (msg.t === 'resume') {
    const acct = sessionAcct(msg.token);
    if (!acct || !acctDB.accounts[acct]) { logAuth(transport, 'resume', acct || '-', 'session'); return { reply: { t: 'autherr', code: 'session', msg: '登录已过期，请重新输入密码' }, acct: null }; }
    logAuth(transport, 'resume', acct, 'ok');
    return { reply: { t: 'authok', acct, token: msg.token, chars: acctCharsPayload(acct), resumed: true }, acct };
  }
  if (msg.t === 'changepass') {
    const acct = sessionAcct(msg.token) || curAcct;
    const err = (text) => { logAuth(transport, 'changepass', acct || '-', 'err'); return { reply: { t: 'changepasserr', msg: text }, acct: null }; };
    if (!acct || !acctDB.accounts[acct]) return err('登录已过期，请重新登录后再改');
    const lockSec = authLocked(acct);
    if (lockSec) return err('尝试过多，已锁定，请 ' + lockSec + ' 秒后再试');
    const rec = acctDB.accounts[acct];
    if (!verifyPass(String(msg.oldPass || ''), rec)) { authFail(acct); return err('旧密码不对'); }
    const np = String(msg.newPass || '');
    if (np.length < 6 || np.length > 64) return err('新密码需 6-64 位');
    rec.salt = crypto.randomBytes(16).toString('hex');
    rec.hash = hashPass(np, rec.salt);
    flushAccounts(); authFails.delete(acct);
    for (const [tk, ss] of sessions) if (ss.acct === acct && tk !== msg.token) sessions.delete(tk);
    logAuth(transport, 'changepass', acct, 'ok');
    return { reply: { t: 'changepassok' }, acct };
  }
  if (msg.t === 'peek') {
    const acct = sessionAcct(msg.token) || curAcct;
    const nm = String(msg.name || '').slice(0, 32);
    if (!acct) return { reply: { t: 'peek', name: nm, exists: false, save: null, code: 'noauth' }, acct: null };
    const owner = acctDB.charOwner[nm] || null;
    if (owner && owner !== acct) return { reply: { t: 'peek', name: nm, exists: true, save: null, code: 'owned' }, acct };
    const sv = nm ? saves[nm] : null;
    return { reply: { t: 'peek', name: nm, exists: !!sv, save: sv || null, code: owner ? 'mine' : (sv ? 'unclaimed' : 'new') }, acct };
  }
  return { reply: { t: 'autherr', code: 'badreq', msg: 'bad request' }, acct: null };
}
function handle(client, msg) {
  if (!msg || typeof msg !== 'object') return;
  if (['auth', 'resume', 'changepass', 'peek'].includes(msg.t)) {
    const out = authReply(msg, client.acct, 'ws');
    if (out.acct) client.acct = out.acct;
    wsSend(client.ws, JSON.stringify(out.reply));
    return;
  }
  if (client.rejected) return; // 同名被拦的连接: 什么都不处理
  if (msg.t === 'ping') { wsSend(client.ws, JSON.stringify({ t: 'pong' })); return; }
  if (msg.t === 'join') {
    const name = String(msg.name || '无名').slice(0, 32), id = String(msg.id || '').slice(0, 64);
    const acct = sessionAcct(msg.token) || client.acct;
    if (!acct || !acctDB.accounts[acct]) { // v73 未登录不许进游戏(知道角色名也不能登)
      wsSend(client.ws, JSON.stringify({ t: 'authreject', code: 'noauth', msg: '请先登录账号' }));
      return;
    }
    const owner = acctDB.charOwner[name] || null;
    if (owner && owner !== acct) { // 已绑定他人的角色: 拒绝
      wsSend(client.ws, JSON.stringify({ t: 'authreject', code: 'owned', msg: '角色「' + name + '」已绑定其他账号' }));
      return;
    }
    client.acct = acct;
    if (!owner) bindChar(acct, name); // 老角色首次登录认领绑定 / 新角色建号即绑定
    // 昵称唯一: 已在线的同名连接处理
    for (const c of clients) {
      if (c === client || !c.joined || c.name !== name) continue;
      if (c.id === id) { // 同一个页面断线重连(服务端重启/切网): 静默顶掉旧连接, 无缝恢复, 不回登录页不广播离开
        c.room = ''; c.id = null;
        if (c.drop) c.drop(); else clients.delete(c);
      } else { // 别人正用这个昵称在线: 拦截, 提示换名, 不注册不广播
        client.rejected = true;
        wsSend(client.ws, JSON.stringify({ t: 'nametaken', name }));
        return;
      }
    }
    client.id = id; client.name = name; client.room = 'main'; client.joined = true; // 全服一个服: 忽略客户端房间, 全部归到固定房间
    if (msg.ver && msg.ver !== SERVER_VER) wsSend(client.ws, JSON.stringify({ t: 'verold', ver: SERVER_VER })); // 旧缓存版本: 提示刷新到同版本一起玩(不踢人)
    const sv = saves[client.name];
    // welcome 带全量在线玩家快照 + 本人存档: 进游戏立刻能看到所有人, 同名老角色直接恢复不新建
    wsSend(client.ws, JSON.stringify({ t: 'welcome', host: roomHost(client.room), peers: roomPeers(client.room), players: playerSnapshots(client.room, client), ver: SERVER_VER, exists: !!sv, save: sv || null, bossState: bossStateMsg() }));
    if (sv) wsSend(client.ws, JSON.stringify({ t: 'load', data: sv }));
    for (const c of clients) if (c.room === client.room) c._sentPx = null; // 有新人进场: 清掉已发标记, 下一拍全员最新位置重发一次(否则静止玩家"没变化不重发"会让新人漏收)
    broadcastRoom(client.room, { t: 'pleasepos' }, client); // 让在线玩家立刻补发一次位置, 新人不用等
    broadcastRoom(client.room, { t: 'sys', ch: 'sys', text: '【系统】' + client.name + ' 来到了王城' }, client);
    sendPeers(client.room);
    return;
  }
  if (msg.t === 'save') { // 存档只写盘, 绝不转发给其他玩家
    if (!client.joined || !client.room || !client.name || !client.acct || acctDB.charOwner[client.name] !== client.acct || !msg.data || typeof msg.data !== 'object' || Array.isArray(msg.data)) return; // v73 只有绑定账号能覆盖该角色存档
    const d = msg.data; d.name = client.name; // 以连接身份为准, 防冒名覆盖别人的档
    try { if (JSON.stringify(d).length > 262144) return; } catch (e) { return; }
    const prevSave = saves[client.name];
    if (saveRegression(prevSave, d)) { // v72 倒退存档拒绝落盘, 把服务端档发回让客户端回滚恢复
      console.log('[save] reject regression', client.name, 'old effLv', saveEffLv(prevSave), prevSave.cls, '-> new effLv', saveEffLv(d), d.cls);
      wsSend(client.ws, JSON.stringify({ t: 'saverejected', data: prevSave }));
      wsSend(client.ws, JSON.stringify({ t: 'load', data: prevSave }));
      return;
    }
    saves[client.name] = d; markSaveDirty();
    wsSend(client.ws, JSON.stringify({ t: 'saveok', savedAt: d.savedAt || 0, rebirth: d.rebirth || 0, lv: d.lv || 1 })); // v82 存档确认, 客户端清待上传标记
    if (mergeBossState(d.bossCd, d.wbCd)) broadcastRoom(client.room, bossStateMsg(), client); // 存档里的冷却同步进全服权威状态
    return;
  }
  if (msg.t === 'rename') { // v73 改名卡: 服务端迁移存档与账号绑定, 新名被占用/已绑定他人则拒绝
    if (!client.joined || !client.acct) return;
    const nn = String(msg.newName || '').trim().slice(0, 32);
    if (nn.length < 2 || nn === client.name || saves[nn] || acctDB.charOwner[nn]) {
      wsSend(client.ws, JSON.stringify({ t: 'renameerr', msg: '这个名字已被占用，换一个' })); return;
    }
    const old = client.name;
    if (saves[old]) { saves[nn] = saves[old]; saves[nn].name = nn; delete saves[old]; markSaveDirty(); }
    delete acctDB.charOwner[old]; acctDB.charOwner[nn] = client.acct;
    const rec = acctDB.accounts[client.acct];
    if (rec) rec.chars = rec.chars.map(c => c === old ? nn : c);
    flushAccounts();
    client.name = nn;
    wsSend(client.ws, JSON.stringify({ t: 'renameok', name: nn }));
    return;
  }
  if (msg.t === 'bossstate') { if (client.joined) wsSend(client.ws, JSON.stringify(bossStateMsg())); return; }
  if (msg.t === 'bossreport') { if (!client.joined) return;
    if (mergeBossState(msg.boss, msg.wb)) broadcastRoom(client.room, bossStateMsg(), client); return; }
  if (msg.t === 'bossdue') { if (!client.joined) return; const mi = parseInt(msg.map, 10);
    if (mi >= 0 && mi < 16 && (bossState.boss[mi] || 0) <= Date.now() + 5000) { delete bossState.boss[mi]; flushBossState(); }
    return; }
  if (msg.t === 'wbdue') { if (!client.joined) return;
    if ((bossState.wb || 0) <= Date.now() + 5000) { bossState.wb = 0; flushBossState(); } return; }
  if (!client.room) return;
  if (msg.t === 'sync') { // 强制全量同步: 把当前全服玩家快照单发给请求者, 对齐名单/地图
    wsSend(client.ws, JSON.stringify({ t: 'sync', players: playerSnapshots(client.room, client), host: roomHost(client.room) }));
    return;
  }
  if (msg.t === 'pos') { client.px = msg; dirtyPos.add(client); return; } // 位置不立即转发: 进合并节拍, 只发同图附近(见下方 flush)
  if (msg.to) { // direct message (trade / party invite / dm)
    for (const c of clients) if (c.id === msg.to) { wsSend(c.ws, JSON.stringify(msg)); break; }
    return;
  }
  if (msg.scope === 'world') { broadcastAll(msg, client); return; }
  broadcastRoom(client.room, msg, client);
}

/* ---------- 位置广播优化: 合并节拍 + 兴趣范围(容量关键) ----------
   旧做法每条 pos 立刻全房转发: N 人同图时每人每秒约 7 条 pos, 总转发 ~7·N·(N-1) 条/秒, 人一多先爆带宽再爆 CPU。
   现在: 服务端只留每人最新位置, 每 150ms 合并 flush 一次; 只发给同地图且 1600px 内的玩家(画面可见约 1200px);
   位置没变化不重发(站桩/挂机零转发)。远处与跨图玩家靠 4 秒一次的精简名册保持在名单里(组队/交易/排行/在线数不受影响)。 */
const dirtyPos = new Set();
setInterval(() => { try {
  if (!dirtyPos.size) return;
  const senders = Array.from(dirtyPos); dirtyPos.clear();
  for (const sc of senders) {
    if (!sc.joined || !sc.px) continue;
    const s = JSON.stringify(sc.px);
    if (s === sc._sentPx) continue; // 没变化不重发
    sc._sentPx = s;
    for (const rc of clients) {
      if (rc === sc || !rc.joined) continue;
      if (!rc.px) { wsSend(rc.ws, s); continue; } // 对方还没上报过位置: 先给一份帮他建玩家表
      if (rc.px.map !== sc.px.map) continue;
      const dx = rc.px.x - sc.px.x, dy = rc.px.y - sc.px.y;
      if (dx * dx + dy * dy > 1600 * 1600) continue;
      wsSend(rc.ws, s);
    }
  }
  } catch (e) { logErr('pos flush', e); }
}, 150);
setInterval(() => { try { // 全服名册(精简版): 4 秒一次
  const list = [];
  for (const c of clients) if (c.joined && c.px) list.push({ id: c.id, name: c.name, map: c.px.map, x: c.px.x, y: c.px.y, lv: c.px.lv, rebirth: c.px.rebirth || 0, cls: c.px.cls, sex: c.px.sex, guild: c.px.guild || '', hp: c.px.hp, maxhp: c.px.maxhp, fx: c.px.fx || null, eq: c.px.eq || '', mount: c.px.mount || 'none', wing: c.px.wing || 'none', fashion: c.px.fashion || 'none', title: c.px.title || 'none', red: !!c.px.red, power: c.px.power || 0, wealth: c.px.wealth || 0, arenaW: c.px.arenaW || 0, arenaStreak: c.px.arenaStreak || 0, arenaBest: c.px.arenaBest || 0, escort: c.px.escort || null });
  if (!list.length) return;
  const s = JSON.stringify({ t: 'roster', list });
  for (const c of clients) if (c.joined) wsSend(c.ws, s);
  } catch (e) { logErr('roster', e); }
}, 4000);

setInterval(() => { try { // 清理假死连接: socket 已毁, 或 45 秒没收到任何消息(客户端每 10 秒有心跳, 正常不会误杀)
  const now = Date.now();
  for (const c of Array.from(clients)) {
    if (c.ws.destroyed || (c.joined && now - (c.lastSeen || now) > 45000)) { if (c.drop) c.drop(); else clients.delete(c); }
  }
  } catch (e) { logErr('cleanup timer', e); }
}, 15000);

server.on('error', (e) => { logErr('server error', e); if (e.code === 'EADDRINUSE') { console.error('[rexie] 端口 ' + PORT + ' 被占用, 退出等守护重试'); process.exit(1); } });
function shutdown(sig) {
  console.log('[rexie] 收到 ' + sig + ', 落盘后退出(守护见退出码0不再拉起)');
  try { saveDirty = true; flushSaves(); } catch (e) { logErr('shutdown flushSaves', e); }
  try { flushBossState(); } catch (e) { logErr('shutdown flushBossState', e); }
  try { flushAccounts(); } catch (e) { logErr('shutdown flushAccounts', e); }
  process.exit(0);
}
process.on('SIGHUP', () => { logErr('SIGHUP ignored (终端会话断开不许杀服, v64防再犯)', new Error('SIGHUP')); });
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
server.listen(PORT, HOST, () => {
  console.log('[rexie] 热血王城联机服务已启动 http://' + HOST + ':' + PORT + '  全服单服; 角色存档 saves.json 已加载 ' + Object.keys(saves).length + ' 个');
});
