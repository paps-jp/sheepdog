# The management server

The admin page of many organizations, and the API the PCs talk to. FastAPI, SQLAlchemy and Jinja2; SQLite while
developing, MariaDB in production, with the same code.

## What is where

```
app/
  main.py          the app: sessions, security headers, routers
  config.py        the settings, from environment variables (.env.example explains each)
  db.py models.py  the database; a new column also goes into _ADDED_COLUMNS of db.py
  security.py      passwords (Argon2), tokens, CSRF
  deps.py          who is signed in / which PC is asking
  routes/          the pages and the API (api.py is for the PCs)
  plain.py         turns a detection into everyday words
  known.py quiet.py attention.py   what is settled by itself, and what still needs a person
  ai.py            the AI analysis (optional)
  billing.py       the paid plan through Stripe (optional; nothing is offered without a key)
  rollout.py       which version goes to which PCs
  i18n.py lang/    the three languages
  templates/ static/
tools/
  smoke_test.py    the tests, in one process with SQLite
  smoke_mariadb.py the same schema checks on MariaDB
  lang_check.py    the words of the pages
  rollout.py       chooses what is delivered to the PCs
deploy/            production: Docker Compose, nginx, backups
```

## Who may do what

- **People** sign in with a mail address and a password (Argon2). The session is a signed cookie, every form carries a
  CSRF token, and signing in is limited in rate.
- **PCs** register with a code made on the admin page (`POST /api/v1/enroll`). The server answers once with a random key
  for that PC and keeps only its SHA-256.
- **Organizations are kept apart.** Every row has a `tenant_id`, and every query of a page is limited to the one of the
  person signed in.
- **One PC is one row** (`app/devices.py`). A PC sends hashes of its SMBIOS UUID and MachineGuid. Registering again in
  the same organization takes the old row over, with a new key. When one key is used by two different PCs, the page says so.
- **Taking a PC off the list** does not delete the row: its key stops working, and what was open is closed. If the PC
  registers again, the row comes back.

## The API for the PCs

| Method | Path | Authorization | For |
|---|---|---|---|
| POST | `/api/v1/enroll` | registration code | registers the PC and returns its key |
| POST | `/api/v1/alerts` | `Bearer` key | sends detections, `{"alerts":[...]}` |
| POST | `/api/v1/heartbeat` | `Bearer` key | says that the PC is alive; the answer carries the contact, the notice for the staff, and a new version if there is one |
| POST | `/api/v1/diag` | `Bearer` key | diagnostic information, only when the person at the PC presses the button |

The rest is in `app/routes/api.py`.

## Run it on your own PC

```bash
cd server
python -m pip install -r requirements.txt
python tools/smoke_test.py      # the tests
python dev_server.py            # http://127.0.0.1:8099
```

Make an organization at `http://127.0.0.1:8099/signup`, then add a PC on the page of the PCs.

## Production

[docs/server-ops.ja.md](../docs/server-ops.ja.md) (in Japanese) is the guide: three ways to put the server on the internet, certificates, updates, backups and
restoring, and what was checked. It uses `deploy/compose.yml` through `deploy/dc.sh`.

`docker-compose.yml` in this folder is an older, smaller setup for a try over plain http on your own PC. Do not use it in production.

## The languages of the pages

- **Sentences are written in English in the code.** Templates use `{{ _("...", name=value) }}` (`_h` when the sentence
  carries markup), Python uses `tr("...", name=value)`, and `static/app.js` uses `W("...")` with the sentence listed in
  `i18n.JS_WORDS`. A table made at import is marked with `N("...")` or `Words({...})`.
- Japanese and Korean are in `app/lang/ja.json` and `ko.json`, with the English sentence as the key. A sentence that is
  missing there shows in English. Values in `{name}` have the same name in all three.
- When one English word needs two translations, put ` ##context` after the key. It is not shown.
- Join sentences with `{{ sp() }}` (Python: `i18n.sentences(a, b)`): nothing in Japanese, a space in the others.
- The language is the one chosen in the menu, then the one the browser asks for, then English. It is remembered for the
  person who signs in. Mail uses the language of the organization's main administrator.
- The sentences of the rules are in `app/lang/rule_said.json` (made from `ui/lang.js` by `node tools/lang_rules.js`; do
  not edit it by hand) and `app/lang/rule_do.json`. Those of rules that are not in this repository are read from
  `app/extra.json` when it is there. Without it, such a notice is worded by the kind of event.
- After a change run `python tools/lang_check.py`. It finds missing and unused sentences, values that differ, and words
  the pages avoid.
- `/legal`, `/terms` and the commands `python -m app.known` and `app.voucher` are in Japanese only.
