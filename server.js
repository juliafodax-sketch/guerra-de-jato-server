'use strict';

/*
 * Guerra de Jato - servidor multiplayer
 * Node.js puro, sem dependencias externas.
 * Contas e amizades: data.json (ou arquivo em DATA_FILE).
 * Salas: somente na memoria (somem quando o servidor reinicia).
 */

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = path.resolve(process.env.DATA_FILE || path.join(__dirname, 'data.json'));
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 64 * 1024;
const SCORE_TO_WIN = 10;
const RESPAWN_MS = 3000;
const ROOM_MAX_AGE_MS = 12 * 60 * 60 * 1000;

// ---------------------------------------------------------------- dados

function emptyData() {
  return {
    secret: crypto.randomBytes(32).toString('hex'),
    users: [],
    friendRequests: [],
    friendships: [],
  };
}

function loadData() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.users)) return emptyData();
    parsed.friendRequests = Array.isArray(parsed.friendRequests) ? parsed.friendRequests : [];
    parsed.friendships = Array.isArray(parsed.friendships) ? parsed.friendships : [];
    if (!parsed.secret) parsed.secret = crypto.randomBytes(32).toString('hex');
    return parsed;
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Aviso: nao foi possivel ler ' + DATA_FILE + ' (' + err.message + '). Comecando vazio.');
    }
    return emptyData();
  }
}

const data = loadData();
const rooms = new Map();

function saveData() {
  const tmp = DATA_FILE + '.tmp';
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

function tokenSecret() {
  return process.env.TOKEN_SECRET || data.secret;
}

// ---------------------------------------------------------------- utilidades

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function fail(res, status, code, message) {
  sendJson(res, status, { ok: false, error: message, code });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Corpo muito grande.'), { status: 413, code: 'body_too_large' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(Object.assign(new Error('JSON invalido.'), { status: 400, code: 'invalid_json' }));
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error('JSON invalido.'), { status: 400, code: 'invalid_json' }));
      }
    });
    req.on('error', reject);
  });
}

function isFiniteNumber(v) {
  return typeof v === 'number' && Number.isFinite(v);
}

function clamp(v, min, max) {
  return Math.min(max, Math.max(min, v));
}

// ---------------------------------------------------------- limite de pedidos

const rateBuckets = new Map();

function rateLimited(req, bucket, limit, windowMs) {
  const ip = (req.socket && req.socket.remoteAddress) || 'desconhecido';
  const key = bucket + ':' + ip;
  const now = Date.now();
  let entry = rateBuckets.get(key);
  if (!entry || now - entry.start >= windowMs) {
    entry = { start: now, count: 0 };
    rateBuckets.set(key, entry);
  }
  entry.count += 1;
  if (rateBuckets.size > 10000) {
    for (const [k, v] of rateBuckets) {
      if (now - v.start >= windowMs) rateBuckets.delete(k);
    }
  }
  return entry.count > limit;
}

// ---------------------------------------------------------------- contas

function publicUser(user) {
  return { id: user.id, username: user.username, createdAt: user.createdAt };
}

function findUserById(id) {
  if (typeof id !== 'string') return null;
  const wanted = id.trim().toUpperCase();
  return data.users.find((u) => u.id === wanted) || null;
}

function findUserByUsername(username) {
  if (typeof username !== 'string') return null;
  const wanted = username.trim().toLowerCase();
  return data.users.find((u) => u.usernameLower === wanted) || null;
}

function newUserId() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let attempt = 0; attempt < 100; attempt += 1) {
    let suffix = '';
    const bytes = crypto.randomBytes(6);
    for (let i = 0; i < 6; i += 1) suffix += alphabet[bytes[i] % alphabet.length];
    const id = 'GJ-' + suffix;
    if (!findUserById(id)) return id;
  }
  throw new Error('Nao foi possivel gerar um ID novo.');
}

function hashPassword(password, saltHex) {
  return crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64).toString('hex');
}

function makeToken(user) {
  const payload = Buffer.from(
    JSON.stringify({ id: user.id, exp: Date.now() + TOKEN_TTL_MS })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', tokenSecret()).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function authUser(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return null;
  const parts = match[1].trim().split('.');
  if (parts.length !== 2) return null;
  const expected = crypto.createHmac('sha256', tokenSecret()).update(parts[0]).digest('base64url');
  const given = Buffer.from(parts[1]);
  const wanted = Buffer.from(expected);
  if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!payload || typeof payload.id !== 'string' || !isFiniteNumber(payload.exp)) return null;
  if (payload.exp < Date.now()) return null;
  return findUserById(payload.id);
}

function validateCredentials(body) {
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!/^[A-Za-z0-9_.-]{3,20}$/.test(username)) {
    return { error: 'Nome de usuario precisa ter de 3 a 20 letras, numeros, ponto, traco ou underline, sem espacos.' };
  }
  if (password.length < 4 || password.length > 100) {
    return { error: 'Senha precisa ter de 4 a 100 caracteres.' };
  }
  return { username, password };
}

function authResponse(res, status, user) {
  sendJson(res, status, {
    ok: true,
    token: makeToken(user),
    id: user.id,
    username: user.username,
    user: publicUser(user),
  });
}

// ---------------------------------------------------------------- amizades

function areFriends(a, b) {
  return data.friendships.some(
    (f) => (f.a === a && f.b === b) || (f.a === b && f.b === a)
  );
}

function friendIdsOf(id) {
  const ids = [];
  for (const f of data.friendships) {
    if (f.a === id) ids.push(f.b);
    else if (f.b === id) ids.push(f.a);
  }
  return ids;
}

// ---------------------------------------------------------------- salas

const MODES = { '1v1': 1, '2v2': 2, '3v3': 3, '4v4': 4 };
const SIDES = ['azul', 'vermelho'];

function newRoomCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let attempt = 0; attempt < 100; attempt += 1) {
    let code = '';
    const bytes = crypto.randomBytes(6);
    for (let i = 0; i < 6; i += 1) code += alphabet[bytes[i] % alphabet.length];
    if (!rooms.has(code)) return code;
  }
  throw new Error('Nao foi possivel gerar um codigo de sala.');
}

function humansOnSide(room, side) {
  return room.players.filter((p) => p.side === side);
}

function botsForRoom(room) {
  const bots = [];
  for (const side of SIDES) {
    const missing = room.perTeam - humansOnSide(room, side).length;
    for (let i = 1; i <= missing; i += 1) {
      const id = 'BOT-' + side.toUpperCase() + '-' + i;
      const saved = room.botStates[id] || {};
      bots.push({
        id,
        username: 'Bot ' + (side === 'azul' ? 'Azul' : 'Vermelho') + ' ' + i,
        side,
        isBot: true,
        slot: i,
        kills: saved.kills || 0,
        deaths: saved.deaths || 0,
        state: saved.state || null,
        respawnAt: saved.respawnAt || null,
      });
    }
  }
  return bots;
}

function reviveIfRespawnDue(holder) {
  if (holder.respawnAt && holder.respawnAt <= Date.now()) {
    holder.respawnAt = null;
    if (holder.state) {
      holder.state = Object.assign({}, holder.state, { hp: 100, alive: true, updatedAt: Date.now() });
    }
  }
}

function playerView(p) {
  reviveIfRespawnDue(p);
  return {
    id: p.id,
    username: p.username,
    side: p.side,
    isBot: false,
    isHost: p.isHost,
    kills: p.kills,
    deaths: p.deaths,
    state: p.state,
    respawnAt: p.respawnAt,
  };
}

function roomView(room) {
  const bots = botsForRoom(room);
  for (const bot of bots) reviveIfRespawnDue(bot);
  const players = room.players.map(playerView);
  const sides = {};
  for (const side of SIDES) {
    sides[side] = {
      capacity: room.perTeam,
      players: players.filter((p) => p.side === side),
      bots: bots.filter((b) => b.side === side),
    };
  }
  return {
    code: room.code,
    mode: room.mode,
    perTeam: room.perTeam,
    hostId: room.hostId,
    status: room.status,
    score: { azul: room.score.azul, vermelho: room.score.vermelho, blue: room.score.azul, red: room.score.vermelho },
    scoreToWin: SCORE_TO_WIN,
    winner: room.winner,
    players,
    bots,
    botsActive: room.status === 'playing',
    sides,
    createdAt: room.createdAt,
    startedAt: room.startedAt,
    finishedAt: room.finishedAt,
  };
}

function getRoom(code) {
  if (typeof code !== 'string') return null;
  const room = rooms.get(code.trim().toUpperCase());
  if (!room) return null;
  if (Date.now() - room.createdAt > ROOM_MAX_AGE_MS) {
    rooms.delete(room.code);
    return null;
  }
  return room;
}

function addPlayerToRoom(room, user, side) {
  const player = {
    id: user.id,
    username: user.username,
    side,
    isHost: room.hostId === user.id,
    kills: 0,
    deaths: 0,
    state: null,
    respawnAt: null,
    joinedAt: Date.now(),
  };
  room.players.push(player);
  return player;
}

function validateSide(body) {
  let side = typeof body.side === 'string' ? body.side.trim().toLowerCase() : '';
  if (side === 'blue') side = 'azul';
  if (side === 'red') side = 'vermelho';
  return SIDES.includes(side) ? side : null;
}

function validateState(body) {
  const fields = ['x', 'y', 'z', 'yaw', 'pitch'];
  for (const f of fields) {
    if (!isFiniteNumber(body[f])) return { error: 'Campo ' + f + ' precisa ser um numero.' };
  }
  const hp = body.hp === undefined ? 100 : body.hp;
  if (!isFiniteNumber(hp)) return { error: 'Campo hp precisa ser um numero.' };
  const alive = body.alive === undefined ? hp > 0 : body.alive;
  if (typeof alive !== 'boolean') return { error: 'Campo alive precisa ser true ou false.' };
  let shots = [];
  if (body.shots !== undefined) {
    if (!Array.isArray(body.shots) || body.shots.length > 50) {
      return { error: 'Campo shots precisa ser uma lista com no maximo 50 tiros.' };
    }
    for (const shot of body.shots) {
      if (!shot || typeof shot !== 'object') return { error: 'Tiro invalido em shots.' };
      for (const f of ['x', 'y', 'z', 'vx', 'vy', 'vz']) {
        if (!isFiniteNumber(shot[f])) return { error: 'Campo ' + f + ' do tiro precisa ser um numero.' };
      }
      shots.push({ x: shot.x, y: shot.y, z: shot.z, vx: shot.vx, vy: shot.vy, vz: shot.vz });
    }
  }
  return {
    state: {
      x: clamp(body.x, -100000, 100000),
      y: clamp(body.y, -100000, 100000),
      z: clamp(body.z, -100000, 100000),
      yaw: body.yaw,
      pitch: clamp(body.pitch, -Math.PI, Math.PI),
      hp: clamp(hp, 0, 100),
      alive,
      shots,
      updatedAt: Date.now(),
    },
  };
}

function statePayload(room, me) {
  const view = roomView(room);
  const others = view.players.filter((p) => p.id !== me.id);
  const mine = view.players.find((p) => p.id === me.id) || null;
  return {
    ok: true,
    code: room.code,
    status: room.status,
    score: view.score,
    scoreToWin: SCORE_TO_WIN,
    winner: room.winner,
    me: mine,
    others,
    players: view.players,
    bots: view.bots,
    room: view,
  };
}

// ---------------------------------------------------------------- rotas

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const method = req.method;

  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400',
    });
    return res.end();
  }

  if (rateLimited(req, 'geral', 2000, 60 * 1000)) {
    return fail(res, 429, 'rate_limited', 'Muitos pedidos seguidos. Espere um pouco e tente de novo.');
  }

  // Saude
  if (method === 'GET' && pathname === '/') {
    return sendJson(res, 200, {
      ok: true,
      service: 'guerra-de-jato-server',
      version: '1.0.0',
      users: data.users.length,
      rooms: rooms.size,
      uptimeSeconds: Math.floor(process.uptime()),
    });
  }

  const isAuthRoute = pathname === '/api/register' || pathname === '/api/login';
  if (isAuthRoute && rateLimited(req, 'auth', 60, 60 * 1000)) {
    return fail(res, 429, 'rate_limited', 'Muitas tentativas seguidas. Espere um pouco e tente de novo.');
  }

  // Cadastro
  if (method === 'POST' && pathname === '/api/register') {
    const body = await readBody(req);
    const check = validateCredentials(body);
    if (check.error) return fail(res, 400, 'invalid_input', check.error);
    if (findUserByUsername(check.username)) {
      return fail(res, 409, 'username_taken', 'Esse nome de usuario ja existe. Escolha outro.');
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: newUserId(),
      username: check.username,
      usernameLower: check.username.toLowerCase(),
      salt,
      passwordHash: hashPassword(check.password, salt),
      createdAt: Date.now(),
    };
    data.users.push(user);
    saveData();
    return authResponse(res, 201, user);
  }

  // Login
  if (method === 'POST' && pathname === '/api/login') {
    const body = await readBody(req);
    const check = validateCredentials(body);
    if (check.error) return fail(res, 400, 'invalid_input', check.error);
    const user = findUserByUsername(check.username);
    if (!user) return fail(res, 401, 'invalid_credentials', 'Usuario ou senha errados.');
    const given = Buffer.from(hashPassword(check.password, user.salt), 'hex');
    const wanted = Buffer.from(user.passwordHash, 'hex');
    if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) {
      return fail(res, 401, 'invalid_credentials', 'Usuario ou senha errados.');
    }
    return authResponse(res, 200, user);
  }

  // Daqui para baixo precisa estar logado.
  const me = authUser(req);
  if (!me) return fail(res, 401, 'unauthorized', 'Faca login primeiro.');

  if (method === 'GET' && pathname === '/api/me') {
    return sendJson(res, 200, {
      ok: true,
      id: me.id,
      username: me.username,
      createdAt: me.createdAt,
      user: publicUser(me),
    });
  }

  // Amizades
  if (method === 'GET' && pathname === '/api/friends') {
    const friends = friendIdsOf(me.id)
      .map(findUserById)
      .filter(Boolean)
      .map(publicUser);
    const incoming = data.friendRequests
      .filter((r) => r.toId === me.id)
      .map((r) => {
        const from = findUserById(r.fromId);
        return from ? Object.assign(publicUser(from), { fromId: from.id }) : null;
      })
      .filter(Boolean);
    const outgoing = data.friendRequests
      .filter((r) => r.fromId === me.id)
      .map((r) => {
        const to = findUserById(r.toId);
        return to ? Object.assign(publicUser(to), { toId: to.id }) : null;
      })
      .filter(Boolean);
    return sendJson(res, 200, { ok: true, friends, incoming, outgoing });
  }

  if (method === 'POST' && pathname === '/api/friends/request') {
    const body = await readBody(req);
    const target = findUserById(body.targetId) || findUserByUsername(body.targetId);
    if (!target) return fail(res, 404, 'user_not_found', 'Nao achei esse ID. Confira o GJ- do seu amigo.');
    if (target.id === me.id) return fail(res, 400, 'invalid_input', 'Voce nao pode adicionar voce mesmo.');
    if (areFriends(me.id, target.id)) {
      return sendJson(res, 200, { ok: true, status: 'already_friends', target: publicUser(target) });
    }
    const reverseIndex = data.friendRequests.findIndex(
      (r) => r.fromId === target.id && r.toId === me.id
    );
    if (reverseIndex >= 0) {
      data.friendRequests.splice(reverseIndex, 1);
      data.friendships.push({ a: me.id, b: target.id, createdAt: Date.now() });
      saveData();
      return sendJson(res, 200, { ok: true, status: 'accepted', target: publicUser(target) });
    }
    const already = data.friendRequests.some((r) => r.fromId === me.id && r.toId === target.id);
    if (!already) {
      data.friendRequests.push({ fromId: me.id, toId: target.id, createdAt: Date.now() });
      saveData();
    }
    return sendJson(res, already ? 200 : 201, {
      ok: true,
      status: 'pending',
      target: publicUser(target),
    });
  }

  if (method === 'POST' && pathname === '/api/friends/respond') {
    const body = await readBody(req);
    const from = findUserById(body.fromId) || findUserByUsername(body.fromId);
    if (!from) return fail(res, 404, 'user_not_found', 'Nao achei esse ID.');
    if (typeof body.accept !== 'boolean') {
      return fail(res, 400, 'invalid_input', 'Campo accept precisa ser true ou false.');
    }
    const index = data.friendRequests.findIndex((r) => r.fromId === from.id && r.toId === me.id);
    if (index < 0) return fail(res, 404, 'request_not_found', 'Nenhum pedido desse jogador para voce.');
    data.friendRequests.splice(index, 1);
    if (body.accept && !areFriends(me.id, from.id)) {
      data.friendships.push({ a: me.id, b: from.id, createdAt: Date.now() });
    }
    saveData();
    return sendJson(res, 200, {
      ok: true,
      status: body.accept ? 'accepted' : 'rejected',
      target: publicUser(from),
    });
  }

  // Criar sala
  if (method === 'POST' && pathname === '/api/rooms') {
    const body = await readBody(req);
    const mode = typeof body.mode === 'string' ? body.mode.trim().toLowerCase() : '';
    if (!MODES[mode]) return fail(res, 400, 'invalid_input', 'Modo precisa ser 1v1, 2v2, 3v3 ou 4v4.');
    const side = validateSide(body);
    if (!side) return fail(res, 400, 'invalid_input', 'Lado precisa ser azul ou vermelho.');
    const room = {
      code: newRoomCode(),
      mode,
      perTeam: MODES[mode],
      hostId: me.id,
      status: 'waiting',
      score: { azul: 0, vermelho: 0 },
      winner: null,
      players: [],
      botStates: {},
      createdAt: Date.now(),
      startedAt: null,
      finishedAt: null,
    };
    rooms.set(room.code, room);
    addPlayerToRoom(room, me, side);
    return sendJson(res, 201, { ok: true, code: room.code, room: roomView(room) });
  }

  // Entrar na sala
  if (method === 'POST' && pathname === '/api/rooms/join') {
    const body = await readBody(req);
    const room = getRoom(body.code);
    if (!room) return fail(res, 404, 'room_not_found', 'Sala nao encontrada. Confira o codigo.');
    const side = validateSide(body);
    if (!side) return fail(res, 400, 'invalid_input', 'Lado precisa ser azul ou vermelho.');
    if (room.status === 'finished') return fail(res, 409, 'room_finished', 'Essa partida ja acabou.');
    const existing = room.players.find((p) => p.id === me.id);
    if (existing) {
      if (existing.side !== side && room.status === 'waiting') {
        if (humansOnSide(room, side).length >= room.perTeam) {
          return fail(res, 409, 'side_full', 'Esse lado ja esta cheio.');
        }
        existing.side = side;
      }
      return sendJson(res, 200, { ok: true, code: room.code, room: roomView(room) });
    }
    if (humansOnSide(room, side).length >= room.perTeam) {
      return fail(res, 409, 'side_full', 'Esse lado ja esta cheio. Tente o outro lado.');
    }
    addPlayerToRoom(room, me, side);
    return sendJson(res, 200, { ok: true, code: room.code, room: roomView(room) });
  }

  // Rotas /api/rooms/:code[/acao]
  const roomMatch = /^\/api\/rooms\/([A-Za-z0-9-]+)(\/(start|state|kill))?$/.exec(pathname);
  if (roomMatch) {
    const room = getRoom(roomMatch[1]);
    if (!room) return fail(res, 404, 'room_not_found', 'Sala nao encontrada. Confira o codigo.');
    const action = roomMatch[3] || null;
    const myPlayer = room.players.find((p) => p.id === me.id) || null;

    if (method === 'GET' && !action) {
      return sendJson(res, 200, { ok: true, code: room.code, room: roomView(room) });
    }

    if (method === 'POST' && action === 'start') {
      await readBody(req);
      if (room.hostId !== me.id) return fail(res, 403, 'not_host', 'So quem criou a sala pode comecar.');
      if (room.status === 'finished') return fail(res, 409, 'room_finished', 'Essa partida ja acabou.');
      if (room.status === 'waiting') {
        room.status = 'playing';
        room.startedAt = Date.now();
      }
      return sendJson(res, 200, { ok: true, code: room.code, room: roomView(room) });
    }

    if (!myPlayer) return fail(res, 403, 'not_in_room', 'Voce nao esta nessa sala.');

    if (method === 'GET' && action === 'state') {
      return sendJson(res, 200, statePayload(room, me));
    }

    if (method === 'POST' && action === 'state') {
      const body = await readBody(req);
      if (room.status !== 'playing') {
        return fail(res, 409, 'room_not_playing', 'A partida ainda nao comecou ou ja acabou.');
      }
      const check = validateState(body);
      if (check.error) return fail(res, 400, 'invalid_input', check.error);
      myPlayer.state = check.state;
      if (check.state.alive) myPlayer.respawnAt = null;
      return sendJson(res, 200, statePayload(room, me));
    }

    if (method === 'POST' && action === 'kill') {
      const body = await readBody(req);
      if (room.status !== 'playing') {
        return fail(res, 409, 'room_not_playing', 'A partida ainda nao comecou ou ja acabou.');
      }
      const victimId = typeof body.victimId === 'string' ? body.victimId.trim().toUpperCase() : '';
      if (!victimId) return fail(res, 400, 'invalid_input', 'Informe victimId.');
      if (victimId === me.id) return fail(res, 400, 'invalid_input', 'Voce nao pode marcar ponto em voce mesmo.');

      const bots = botsForRoom(room);
      const victimPlayer = room.players.find((p) => p.id === victimId) || null;
      const victimBot = bots.find((b) => b.id === victimId) || null;
      if (!victimPlayer && !victimBot) {
        return fail(res, 404, 'victim_not_found', 'Esse jogador nao esta nessa sala.');
      }
      const victimSide = victimPlayer ? victimPlayer.side : victimBot.side;
      if (victimSide === myPlayer.side) {
        return fail(res, 400, 'same_team', 'Esse jogador e do seu time.');
      }

      const now = Date.now();
      if (victimPlayer) {
        reviveIfRespawnDue(victimPlayer);
        if (victimPlayer.respawnAt && victimPlayer.respawnAt > now) {
          return fail(res, 409, 'victim_dead', 'Esse jogador ja caiu e ainda vai renascer.');
        }
        victimPlayer.deaths += 1;
        victimPlayer.respawnAt = now + RESPAWN_MS;
        const old = victimPlayer.state || { x: 0, y: 0, z: 0, yaw: 0, pitch: 0, shots: [] };
        victimPlayer.state = Object.assign({}, old, { hp: 0, alive: false, shots: [], updatedAt: now });
      } else {
        const saved = room.botStates[victimId] || { kills: 0, deaths: 0, state: null, respawnAt: null };
        if (saved.respawnAt && saved.respawnAt > now) {
          return fail(res, 409, 'victim_dead', 'Esse bot ja caiu e ainda vai renascer.');
        }
        saved.deaths += 1;
        saved.respawnAt = now + RESPAWN_MS;
        saved.state = { hp: 0, alive: false, updatedAt: now };
        room.botStates[victimId] = saved;
      }

      myPlayer.kills += 1;
      room.score[myPlayer.side] += 1;
      if (room.score[myPlayer.side] >= SCORE_TO_WIN) {
        room.status = 'finished';
        room.winner = myPlayer.side;
        room.finishedAt = now;
      }
      const payload = statePayload(room, me);
      payload.killerId = me.id;
      payload.victimId = victimId;
      payload.respawnAt = now + RESPAWN_MS;
      payload.respawnInMs = RESPAWN_MS;
      return sendJson(res, 200, payload);
    }

    return fail(res, 405, 'method_not_allowed', 'Metodo nao permitido nessa rota.');
  }

  return fail(res, 404, 'not_found', 'Rota nao encontrada.');
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    const status = err.status || 500;
    if (status >= 500) console.error(err);
    if (!res.headersSent) {
      fail(res, status, err.code || 'server_error', status >= 500 ? 'Erro no servidor.' : err.message);
    } else {
      res.end();
    }
  });
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    const address = server.address();
    console.log('guerra-de-jato-server ouvindo na porta ' + address.port);
  });
}

module.exports = { server };
