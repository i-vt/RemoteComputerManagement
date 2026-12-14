#!/usr/bin/env node
// tools/check_panel_builder_options.js - panel/builder drift gate.
//
// WHY: the panel's Builder page (panel/index.html + panel/js/builder.js)
// must expose every option the builder CLI accepts (src/bin/builder.rs,
// struct Cli). The two sides have drifted before - new CLI flags shipped
// without panel controls. This script fails when that happens again.
//
// WHAT it checks, for every #[arg(long)] field in struct Cli:
// 1. WIRED - the flag's payload key (snake_case, or the documented
// alias below) appears in panel/js/builder.js, i.e. build() forwards
// it to POST /api/builder/build.
// 2. EXPOSED - panel/index.html carries a control whose id is
// builder-<flag-name-dashed> (or the documented alias below).
//
// Aliases exist where the panel deliberately reshapes a flag:
// hibernation -> payload hibernation_mode / #builder-hibernation
// guard_hours -> payload guard_hour_start + guard_hour_end
// (the UI splits the CLI's "HH-HH" window in two)
// no_sign -> payload sign (tri-state: checked = --sign,
// unchecked = --no-sign) / #builder-sign
// sni_override -> #builder-sni-override
// alpn_protocols -> #builder-alpn
// profile_file -> profile_json inline content / #builder-profile-json
// (the server materializes the temp file itself)
// fallback_file -> fallback_json inline content / #builder-fallback-json
// icon -> icon_b64 upload / #builder-icon-file
// certs_dir -> certs_*_b64 upload / #builder-certs-ca
//
// Usage: node tools/check_panel_builder_options.js (from the repo root)
// Exit: 0 = every CLI flag wired and exposed - 1 = drift detected
//
// No dependencies; node >= 14.

'use strict';

const fs   = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');

function read(rel) {
    return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

// ── Extract the Cli struct body from src/bin/builder.rs ────────────────

const rs = read('src/bin/builder.rs');
const structStart = rs.indexOf('struct Cli {');
if (structStart === -1) {
    console.error('FAIL: struct Cli not found in src/bin/builder.rs');
    process.exit(1);
}
const structEnd = rs.indexOf('\n}', structStart);
if (structEnd === -1) {
    console.error('FAIL: struct Cli body not terminated in src/bin/builder.rs');
    process.exit(1);
}
const body = rs.slice(structStart, structEnd);

// Fields with #[arg(long ...)] directly above them - or on the same line,
// e.g. `#[arg(long, default_value = "4443")] port: String,`. Every arg
// attr in this file is single-line; doc comments sit above the attr.
const fields = [];
let pendingLong = false;
for (const line of body.split('\n')) {
    if (line.includes('#[arg(')) {
        pendingLong = /\blong\b/.test(line);
        // The field may share the line with the attr (after the closing ")]").
        const close = line.lastIndexOf(')]');
        const fm = line.slice(close + 2).match(/^\s*([a-z][a-z0-9_]*)\s*:/);
        if (fm) {
            if (pendingLong) fields.push(fm[1]);
            pendingLong = false;
        }
        continue;
    }
    const fm = line.match(/^\s*([a-z][a-z0-9_]*)\s*:/);
    if (fm) {
        if (pendingLong) fields.push(fm[1]);
        pendingLong = false;
        continue;
    }
    if (line.trim() && !line.trim().startsWith('//') && !line.trim().startsWith('#[')) {
        pendingLong = false;
    }
}

if (fields.length === 0) {
    console.error('FAIL: no #[arg(long)] fields parsed from struct Cli');
    process.exit(1);
}

// ── Documented reshapes (see header) ───────────────────────────────────

// Cli field -> payload key builder.js must contain.
const PAYLOAD_ALIAS = {
    hibernation:   'hibernation_mode',
    guard_hours:   'guard_hour_start',
    no_sign:       'sign',
    profile_file:  'profile_json',
    fallback_file: 'fallback_json',
    icon:          'icon_b64',
    certs_dir:     'certs_ca_b64',
};

// Cli field -> control id panel/index.html must contain.
const ID_ALIAS = {
    hibernation:    'builder-hibernation',
    guard_hours:    'builder-guard-hour-start',
    no_sign:        'builder-sign',
    sni_override:   'builder-sni-override',
    alpn_protocols: 'builder-alpn',
    profile_file:   'builder-profile-json',
    fallback_file:  'builder-fallback-json',
    icon:           'builder-icon-file',
    certs_dir:      'builder-certs-ca',
};

// ── Check every flag ───────────────────────────────────────────────────

const js   = read('panel/js/builder.js');
const html = read('panel/index.html');

function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// "Wired" = builder.js READS the control and SENDS the payload key:
// `payload.<key> =`, an object-literal `<key>:` entry, or a shorthand
// `<key>,` entry (host/port use the shorthand form in build()).
function wiredInJs(key, controlId) {
    if (!js.includes("'" + controlId + "'")) return false;
    const esc = escapeRe(key);
    return new RegExp('payload\\.' + esc + '\\b').test(js)
        || new RegExp('(^|[^\\w])' + esc + '\\s*[:,]', 'm').test(js);
}

let failures = 0;
for (const field of fields) {
    const flag       = '--' + field.replace(/_/g, '-');
    const payloadKey = PAYLOAD_ALIAS[field] || field;
    const controlId  = ID_ALIAS[field] || ('builder-' + field.replace(/_/g, '-'));

    const wired   = wiredInJs(payloadKey, controlId);
    const exposed = html.includes('id="' + controlId + '"');

    if (wired && exposed) {
        console.log('ok    ' + flag.padEnd(28) + 'payload=' + payloadKey + ' id=' + controlId);
    } else {
        failures++;
        if (!wired)   console.log('FAIL  ' + flag.padEnd(28) + 'control "' + controlId + '" not read or payload key "' + payloadKey + '" not sent in panel/js/builder.js');
        if (!exposed) console.log('FAIL  ' + flag.padEnd(28) + 'control id "' + controlId + '" missing from panel/index.html');
    }
}

console.log('');
console.log(fields.length + ' CLI flags checked, ' + failures + ' failure(s)');
if (failures > 0) {
    console.error('DRIFT: builder CLI options missing from the panel UI - update panel/index.html and panel/js/builder.js');
    process.exit(1);
}
console.log('PASS: every builder CLI option is wired and exposed in the panel');
