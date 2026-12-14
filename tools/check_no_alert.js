#!/usr/bin/env node
// tools/check_no_alert.js - panel alert() gate.
//
// WHY: the panel must never surface a bare browser alert() - it blocks the
// UI thread, looks broken next to the dark theme, and bypasses the styled
// notification system. Operator-facing messages go through
// window.Modal.alert(msg, type) (styled modal, see panel/js/notify.js) or
// window.Notify.toast(msg, type) (auto-dismissing toast).
//
// WHAT it checks, for every .js / .html file under panel/:
// - no BARE alert(...) call: `alert(` not preceded by a dot, word char
// or '$' (so Modal.alert / Notify.alert-style helpers still pass)
// - no window.alert(...) (same browser dialog, just namespaced)
// Object-literal method DEFINITIONS like `alert(msg, type) {` in
// notify.js are not calls and are excluded.
//
// Exit 0 = clean, 1 = at least one bare alert() survives.
//
// Usage: node tools/check_no_alert.js (from the repo root)

const fs = require('fs');
const path = require('path');

const PANEL_DIR = path.join(__dirname, '..', 'panel');

// Bare call: `alert(` at start of token (not `.alert(`, not `xalert(`).
const BARE_CALL   = /(^|[^\w$.])alert\s*\(/g;
const WINDOW_CALL = /\bwindow\s*\.\s*alert\s*\(/;
// Method-shorthand definition in an object literal: `alert(msg, ...) {`
const DEFINITION  = /^\s*(?:async\s+)?alert\s*\([^)]*\)\s*\{\s*$/;

function* walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) yield* walk(p);
        else if (/\.(js|html)$/.test(entry.name)) yield p;
    }
}

let failures = 0;
let scanned = 0;

for (const file of walk(PANEL_DIR)) {
    scanned++;
    const rel = path.relative(path.join(__dirname, '..'), file);
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, i) => {
        if (DEFINITION.test(line)) return;   // method definition, not a call
        BARE_CALL.lastIndex = 0;
        if (BARE_CALL.test(line) || WINDOW_CALL.test(line)) {
            console.error(`FAIL ${rel}:${i + 1}: bare alert() call`);
            console.error(`     ${line.trim()}`);
            failures++;
        }
    });
}

if (failures > 0) {
    console.error(`\ncheck_no_alert: ${failures} bare alert() call(s) in panel/ - ` +
        `use window.Modal.alert(msg, type) or window.Notify.toast(msg, type) instead.`);
    process.exit(1);
}
console.log(`check_no_alert: OK (${scanned} panel files scanned, no bare alert() calls)`);
