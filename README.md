# Meridian Expenses — Node.js / Express

Issued for **CCT PGDip Cybersecurity (Sep 2026 intake)**, Secure Programming and Scripting, **CA1 (40%)**.

> ## ⚠️ This application is deliberately insecure
> It is a teaching artefact. It contains multiple serious, exploitable security
> defects **on purpose**. Do not deploy it, do not put it on a public network,
> and do not reuse any of this code in real work.
>
> It binds to **127.0.0.1 only**. Keep it that way.
>
> All data in it is fabricated. No real person, account or payment appears here.

## What it is

A small staff expense-claim portal: staff sign in, submit claims, view their own
claims and download receipts. Finance and admin roles exist. It is about the size
of a real internal tool that nobody security-reviewed.

## Running it (remediated version)

This is the **remediated** codebase. The JWT signing key is no longer hard-coded; it
must be supplied as an environment variable, or the application refuses to start. Set
JWT_SECRET to a new, random value of your own before starting (do not reuse the old
development key).

In Command Prompt (Windows), set the key and start the app:

```
npm install
npm run seed
set "JWT_SECRET=REPLACE_WITH_YOUR_RANDOM_SECRET"
npm start
```

Replace REPLACE_WITH_YOUR_RANDOM_SECRET with your own random value before running.

- npm run seed creates expenses.db and the sample receipts.
- npm start serves the app at http://127.0.0.1:3000.

I tested the login, claims, authorisation, receipt, profile, secret and redirect
findings on Windows against http://127.0.0.1:3000. The CSV export route (/export)
calls the sqlite3 command-line tool and writes to the /tmp directory, neither of
which is present on a default Windows install, so I did not run a successful CSV
download on Windows; for finding 2.5 I confirmed the input-validation control
(the "Bad month" rejection) rather than a completed export.

Sample accounts (the passwords are weak on purpose):

| Username | Password | Role |
|---|---|---|
| `jdoe` | `password1` | staff |
| `rsmith` | `letmein` | staff |
| `achen` | `Summer2026` | finance |
| `admin` | `admin` | admin |

## Your task

The brief is the authority — this file only tells you how to run the thing. In
summary you must identify **at least six distinct security vulnerabilities**,
demonstrate each one, classify it, assess its impact, and fix it.

Two things students routinely lose marks on:

- **Six distinct vulnerabilities, not six instances of one.** Three injectable
  parameters in the same query pattern is one vulnerability found three times.
- **A proof-of-concept is required.** "This looks vulnerable to X" scores far
  below a request, a response and a screenshot showing X actually happening.

## Rules of engagement

Test **only** this application, **only** on your own machine, **only** on
localhost. Nothing here authorises you to test any CCT system, any third-party
site, or anything else. Doing so is a disciplinary matter and, under the Criminal
Justice (Offences Relating to Information Systems) Act 2017, potentially a
criminal one.

## Declaring AI use

The AI Fluency declaration table in the brief is compulsory. Using a tool to help
find or explain a vulnerability is permitted; not declaring it is not.
