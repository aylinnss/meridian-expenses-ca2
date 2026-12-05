// Shared set-up for the security test suite. Runs the app in-process against a
// throwaway database so tests are deterministic and never touch real data.
const os = require('os');
const path = require('path');
const fs = require('fs');
const request = require('supertest');

const DB = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'meridian-')), 'test.db');
process.env.APP_DB = DB;
// Test-only signing key, generated per run. Never a real secret.
process.env.JWT_SECRET = process.env.JWT_SECRET || require('crypto').randomBytes(32).toString('hex');

const seed = require('../../seed');
seed(DB);
const app = require('../../server');
const policy = require('./access-policy.json');

function reseed() { seed(DB); }

async function agentFor(who) {
  const agent = request.agent(app); // keeps the session cookie between requests
  if (who !== 'anon') {
    const { username, password } = policy.users[who];
    const res = await agent.post('/login').type('form').send({ username, password });
    if (!res.headers['set-cookie']) throw new Error(`login failed for ${who}`);
  }
  return agent;
}

// Read the database through a separate connection to assert on stored state.
function query(sql, ...args) {
  const Database = require('better-sqlite3');
  const db = new Database(DB, { readonly: true });
  try { return db.prepare(sql).all(...args); } finally { db.close(); }
}

module.exports = { app, agentFor, reseed, query, policy };