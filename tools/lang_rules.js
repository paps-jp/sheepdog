#!/usr/bin/env node
/* Makes src/lang_rules.inc: what a rule found, in English and in Korean, for the notification
 * by the icon (src/lang.c, sd_rule_said). The sentences are those of ui/lang.js (en.rules and
 * ko.rules, under the rule's Japanese sentence), so the page and the notification say the same.
 * And server/app/lang/rule_said.json: the same sentences for the console (server/app/i18n.py).
 *
 *     node tools/lang_rules.js            writes the files
 *     node tools/lang_rules.js --check    exit 1 when a file is not what would be written
 *
 * ui/test/lang.test.js fails when a file is behind ui/lang.js. */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const LANG = require('../ui/lang.js');
const OUT = path.join(__dirname, '..', 'src', 'lang_rules.inc');
const OUT_SERVER = path.join(__dirname, '..', 'server', 'app', 'lang', 'rule_said.json');

const c = (s) => '"' + String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
const two = (w) => (typeof w === 'string' ? [w, w] : w);
function text() {
  const rows = Object.keys(LANG.en.rules).sort().map((ja) => {
    const en = two(LANG.en.rules[ja]), ko = two(LANG.ko.rules[ja]);
    if (!ko) throw new Error('ko.rules has no wording for: ' + ja);
    return '    { ' + [ja, en[0], en[1], ko[0], ko[1]].map(c).join(',\n      ') + ' },';
  });
  return '/* Made by tools/lang_rules.js from ui/lang.js. Do not edit: change ui/lang.js and run it again.\n'
    + ' * { the rule\'s sentence (ja = ...), English, English on one person\'s own PC, Korean, Korean on one person\'s own PC } */\n'
    + rows.join('\n') + '\n';
}
/* The console is read by the person who looks after the PCs: the wording for an organization. */
function json() {
  const out = {};
  for (const ja of Object.keys(LANG.en.rules).sort()) {
    const ko = LANG.ko.rules[ja];
    if (!ko) throw new Error('ko.rules has no wording for: ' + ja);
    out[ja] = { en: two(LANG.en.rules[ja])[0], ko: two(ko)[0] };
  }
  return JSON.stringify(out, null, 1) + '\n';
}
if (require.main === module) {
  const files = [[OUT, text(), 'src/lang_rules.inc'], [OUT_SERVER, json(), 'server/app/lang/rule_said.json']];
  if (process.argv.includes('--check')) {
    for (const [file, want, name] of files) {
      const have = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') : '';
      if (have !== want) { console.error(name + ' is behind ui/lang.js: run  node tools/lang_rules.js'); process.exit(1); }
    }
  } else {
    for (const [file, want, name] of files) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, want);
      console.log(name + ': ' + Object.keys(LANG.en.rules).length + ' sentences');
    }
  }
}
module.exports = { text, json };
