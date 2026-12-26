/**
 * Obfuscate BR userscripts while preserving ==UserScript== headers.
 * Clean sources stay in downloads/scripts/; obfuscated go to downloads/scripts-obf/
 * then replace downloads/scripts/ for deploy.
 */
const fs = require('fs');
const path = require('path');
const JavaScriptObfuscator = require('javascript-obfuscator');

const SRC = path.join(__dirname, 'downloads', 'scripts');
const OUT = path.join(__dirname, 'downloads', 'scripts');
const BACKUP = path.join(__dirname, 'downloads', 'scripts-clean');

const FILES = [
  'BR_District_Bubble.user.js',
  'BR_Login_Click.user.js',
  'BR_New_Login_Found.user.js',
  'BR_OTP_Submit.user.js',
  'BR_Retry_Login_OTP.user.js',
  'BR_Vehicle_Loop.user.js',
  'BR_Chrome_Title_Keeper.user.js',
  'BR_JS_Injector.user.js',
  'BR_Counter.user.js',
  'BR_Login_AutoFill.user.js',
  'BR_Auto_Captcha.user.js',
  'BR_Auto_OTP.user.js',
];

function looksAlreadyObfuscated(body) {
  const head = body.slice(0, 8000);
  return /function a\(\)\s*\{\s*(?:const|var) \w+=\[/.test(head)
    || /parseInt\(\w+\(0x[0-9a-f]+\)\)/.test(head);
}

function splitHeader(src) {
  const m = src.match(/^([\s\S]*?\/\/\s*==\/UserScript==\s*\r?\n)/);
  if (!m) return { header: '', body: src };
  return { header: m[1], body: src.slice(m[1].length) };
}

if (!fs.existsSync(BACKUP)) fs.mkdirSync(BACKUP, { recursive: true });

for (const file of FILES) {
  const fp = path.join(SRC, file);
  if (!fs.existsSync(fp)) {
    console.warn('SKIP missing', file);
    continue;
  }
  const raw = fs.readFileSync(fp, 'utf8');
  // Keep a clean backup once
  const bp = path.join(BACKUP, file);
  if (!fs.existsSync(bp) || fs.statSync(bp).mtimeMs < fs.statSync(fp).mtimeMs) {
    // Always refresh backup from current if current looks clean (has readable const/let near top)
    const looksClean = /(?:^|\n)\s*(?:const|let|function)\s+\w+/.test(raw.slice(0, 4000))
      && !/\\x[0-9a-f]{2}/i.test(raw.slice(0, 2000));
    if (looksClean || !fs.existsSync(bp)) {
      fs.writeFileSync(bp, raw);
    }
  }
  const { header: rawHeader, body: rawBody } = splitHeader(raw);
  if (looksAlreadyObfuscated(rawBody)) {
    fs.writeFileSync(path.join(OUT, file), raw);
    console.log('SKIP already-obfuscated', file);
    continue;
  }
  const source = fs.existsSync(bp) ? fs.readFileSync(bp, 'utf8') : raw;
  const { header, body } = splitHeader(source);
  if (looksAlreadyObfuscated(body)) {
    fs.writeFileSync(path.join(OUT, file), source);
    console.log('SKIP already-obfuscated', file);
    continue;
  }
  const obfuscated = JavaScriptObfuscator.obfuscate(body, {
    compact: true,
    controlFlowFlattening: false,
    deadCodeInjection: false,
    debugProtection: false,
    disableConsoleOutput: false,
    identifierNamesGenerator: 'hexadecimal',
    renameGlobals: false,
    selfDefending: false,
    simplify: true,
    splitStrings: true,
    splitStringsChunkLength: 8,
    stringArray: true,
    stringArrayEncoding: ['base64'],
    stringArrayThreshold: 0.75,
    transformObjectKeys: false,
    unicodeEscapeSequence: false,
  }).getObfuscatedCode();

  const out = header + obfuscated + '\n';
  fs.writeFileSync(path.join(OUT, file), out);
  console.log('OK', file, source.length, '->', out.length);
}

console.log('Done. Clean backups in', BACKUP);
