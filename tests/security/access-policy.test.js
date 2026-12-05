/**
 * Custom test 1 — access-control policy matrix.
 * Threat: horizontal and vertical privilege escalation (CWE-639, CWE-862,
 * CWE-863; OWASP WSTG-ATHZ-02 / ATHZ-04). Generic SAST cannot see these
 * because "who may read claim 1" exists only in the business policy.
 *
 * One test is generated per row of access-policy.json. Adding a route means
 * adding a row, which a non-programmer can review.
 */
const { agentFor, reseed, policy } = require('./helpers');

beforeEach(() => reseed());

const rows = policy.rules.map((r) => [r.id, r.who, r.method.toUpperCase(), r.path, r.expect, r]);

describe('access-control policy matrix', () => {
  test.each(rows)('%s: %s %s %s -> %i', async (id, who, method, path, expected, rule) => {
    const agent = await agentFor(who);
    let req = agent[rule.method](path);
    if (rule.body) req = req.type('form').send(rule.body);
    const res = await req;

    expect(res.status).toBe(expected);
    if (expected === 302 && who === 'anon') expect(res.headers.location).toBe('/login');

    // Assert on data, not only on status: a 403 that already leaked the record
    // in its body, or a 200 error page, must still fail.
    const body = res.text || '';
    (rule.mustNotContain || []).forEach((s) => expect(body).not.toContain(s));
    (rule.mustContain || []).forEach((s) => expect(body).toContain(s));
  });
});
