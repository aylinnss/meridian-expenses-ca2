/* Create the database with sample data. No real people, no real money.
 * Usage: node seed.js            (writes $APP_DB or ./expenses.db)
 *        require('./seed')(file) (used by the test suite for a fresh copy) */
const Database = require('better-sqlite3');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function seed(file) {
  // Re-create the tables in place (rather than deleting the file) so a running
  // app connection sees the fresh data: the test suite reseeds before each test.
  const db = new Database(file);
  db.exec(`DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS claims;
           CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, name TEXT, role TEXT);
           CREATE TABLE claims (id INTEGER PRIMARY KEY, user_id INTEGER, merchant TEXT,
                                amount REAL, note TEXT, status TEXT);`);
  const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
  // Fixture accounts for a local teaching app (see README). Not real credentials.
  [['jdoe', 'password1', 'Jane Doe', 'staff'], ['rsmith', 'letmein', 'Rob Smith', 'staff'],
    ['achen', 'Summer2026', 'Ada Chen', 'finance'], ['admin', 'admin', 'System Admin', 'admin']]
    .forEach(([u, p, n, r]) => db.prepare(
      'INSERT INTO users (username,password,name,role) VALUES (?,?,?,?)').run(u, md5(p), n, r));
  [[1, 'Dublin Coach', 24.5, 'Client visit'], [1, 'Aer Lingus', 310, 'Conference travel'],
    [2, 'Tesco', 18.2, 'Team lunch'], [3, 'Hotel Riu', 480, 'Offsite accommodation'],
    [4, 'Amazon', 129.99, 'Spare laptop charger']]
    .forEach((c) => db.prepare(
      "INSERT INTO claims (user_id,merchant,amount,note,status) VALUES (?,?,?,?,'pending')").run(...c));
  db.close();
  const dir = path.join(__dirname, 'receipts');
  fs.mkdirSync(dir, { recursive: true });
  for (let i = 1; i <= 5; i++) {
    fs.writeFileSync(path.join(dir, `claim-${i}.txt`),
      `Meridian Expenses — receipt for claim ${i}\nSample data. Not a real receipt.\n`);
  }
  return file;
}

module.exports = seed;

if (require.main === module) {
  console.log('seeded:', seed(process.env.APP_DB || path.join(__dirname, 'expenses.db')));
}