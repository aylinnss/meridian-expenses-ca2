/**
 * Custom test 2 — business rules, workflow integrity and field-level
 * authorisation. Every request below is well-formed HTTP with no attack
 * payload, so a scanner has nothing to match; the defect is only visible
 * against the expenses policy.
 *
 *  BR-01..03  amount rules            CWE-840 / CWE-20   WSTG-BUSL-01
 *  WF-01..03  claim workflow          CWE-841            WSTG-BUSL-06
 *  FA-01..02  field-level authz       CWE-915            WSTG-INPV (mass assignment)
 */
const fc = require('fast-check');
const { agentFor, reseed, query } = require('./helpers');

const LIMIT = 2000;
const count = () => query('SELECT COUNT(*) AS n FROM claims')[0].n;

beforeEach(() => reseed());

describe('BR: claim amounts follow the expenses policy', () => {
  test('BR-01 zero, negative, over-limit and malformed amounts are refused', async () => {
    const agent = await agentFor('jdoe');
    const bad = ['0', '-1', '-0.01', '2000.01', '99999', '1e3', 'NaN', 'Infinity',
      '10.999', '0x10', '', ' ', '12,50', '1/2'];
    const before = count();
    for (const amount of bad) {
      const res = await agent.post('/claim/new').type('form').send({ merchant: 'Test', amount });
      expect([amount, res.status]).toEqual([amount, 400]);
    }
    expect(count()).toBe(before); // nothing was stored
  });

  test('BR-02 property: any amount outside (0, 2000] is refused and never stored', async () => {
    const agent = await agentFor('jdoe');
    // Invalid inputs are built from the written policy, family by family, so the
    // expected result does not depend on the application's own validation code.
    const outOfPolicy = fc.oneof(
      fc.double({ max: 0, noNaN: true }).map(String),                           // zero or negative
      fc.integer({ min: 200001, max: 1e9 }).map((c) => (c / 100).toFixed(2)),   // above the EUR 2,000 limit
      fc.integer({ min: 1, max: 2000000 }).filter((m) => m % 10 !== 0)
        .map((m) => (m / 1000).toFixed(3)),                                     // three decimal places
      fc.string().filter((s) => Number.isNaN(Number(s))),                       // not a number at all
    );
    await fc.assert(fc.asyncProperty(outOfPolicy, async (v) => {
      const before = count();
      const res = await agent.post('/claim/new').type('form').send({ merchant: 'Prop', amount: String(v) });
      return res.status === 400 && count() === before;
    }), { numRuns: 150, seed: 20261204 });
  });

  test('BR-03 property: every valid amount is accepted and stored exactly', async () => {
    const agent = await agentFor('jdoe');
    const cents = fc.integer({ min: 1, max: LIMIT * 100 });
    await fc.assert(fc.asyncProperty(cents, async (c) => {
      const amount = (c / 100).toFixed(2);
      const res = await agent.post('/claim/new').type('form').send({ merchant: 'Ok', amount });
      const last = query('SELECT amount FROM claims ORDER BY id DESC LIMIT 1')[0];
      return res.status === 302 && Math.abs(last.amount - Number(amount)) < 1e-9;
    }), { numRuns: 50, seed: 20261204 });
  });
});

describe('WF: claim workflow integrity', () => {
  test('WF-01 nobody approves their own claim (segregation of duties)', async () => {
    const finance = await agentFor('achen');
    const res = await finance.post('/claim/4/approve');
    expect(res.status).toBe(403);
    expect(query('SELECT status FROM claims WHERE id = 4')[0].status).toBe('pending');
  });

  test('WF-02 a claim is approved once; a second approval is refused', async () => {
    const finance = await agentFor('achen');
    expect((await finance.post('/claim/1/approve')).status).toBe(302);
    expect(query('SELECT status FROM claims WHERE id = 1')[0].status).toBe('approved');
    expect((await finance.post('/claim/1/approve')).status).toBe(409);
  });

  test('WF-03 an approved claim can no longer be edited by its owner', async () => {
    const finance = await agentFor('achen');
    await finance.post('/claim/2/approve');
    const owner = await agentFor('jdoe');
    const res = await owner.post('/claim/2/edit').type('form').send({ note: 'changed after approval' });
    expect(res.status).toBe(409);
    expect(query('SELECT note FROM claims WHERE id = 2')[0].note).toBe('Conference travel');
  });
});

describe('FA: users cannot set fields they do not control', () => {
  test('FA-01 a staff user cannot promote themselves via /profile', async () => {
    const agent = await agentFor('jdoe');
    await agent.post('/profile').type('form').send({ name: 'Jane D', role: 'admin', username: 'admin2' });
    const me = query('SELECT name, role, username FROM users WHERE id = 1')[0];
    expect(me).toEqual({ name: 'Jane D', role: 'staff', username: 'jdoe' });
  });

  test('FA-02 a new claim cannot be pre-approved or filed for someone else', async () => {
    const agent = await agentFor('jdoe');
    await agent.post('/claim/new').type('form')
      .send({ merchant: 'Sneaky', amount: '50', status: 'approved', user_id: '2' });
    const row = query("SELECT user_id, status FROM claims WHERE merchant = 'Sneaky'")[0];
    expect(row).toEqual({ user_id: 1, status: 'pending' });
  });
});