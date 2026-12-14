// ldap_modify.rhai - LDAP attribute changes via ldap3 (simple bind).
// args: panel dc domain user secret dn changes_csv [op(add|replace|delete)]
// changes_csv: attr=val;attr=val2 - original values should be journaled
// by the caller for cleanup (SPN/UPN surgery pattern).

let venv = "./data/ad_bridge";
let dc = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let dn = args[5];
let changes = args[6];
let op = "replace";
if args.len() > 7 && args[7] != "" { op = args[7]; }
if dc == "" || dn == "" || changes == "" {
    return "ERROR usage: ldap_modify panel dc domain user secret dn changes_csv [op]";
}
let b64_venv = internal_base64_encode(venv);
let b64_dc = internal_base64_encode(dc);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_dn = internal_base64_encode(dn);
let b64_changes = internal_base64_encode(changes);
let b64_op = internal_base64_encode(op);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys\nvenv, dc, domain, user, secret, dn, changes, op = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_dc + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_dn + "\")" + ", " + "_b64d(\"" + b64_changes + "\")" + ", " + "_b64d(\"" + b64_op + "\")" + "\ntry:\n    import ldap3\n    s = ldap3.Server(dc, port=389, get_info=ldap3.NONE)\n    pw = secret[3:] if secret.startswith('pw:') else secret\n    who = user + '@' + domain if '@' not in user else user\n    c = ldap3.Connection(s, user=who, password=pw, authentication=ldap3.SIMPLE, auto_bind=True)\n    mods = {}\n    for kv in changes.split(';'):\n        if '=' in kv:\n            k, v = kv.split('=', 1)\n            mods.setdefault(k, []).append(v)\n    if op == 'delete':\n        c.modify(dn, {k: [(ldap3.MODIFY_DELETE, v)] for k, v in mods.items()})\n    elif op == 'add':\n        c.modify(dn, {k: [(ldap3.MODIFY_ADD, v)] for k, v in mods.items()})\n    else:\n        c.modify(dn, {k: [(ldap3.MODIFY_REPLACE, v)] for k, v in mods.items()})\n    if c.result.get('result') == 0:\n        print('LDAP_MODIFY_OK ' + op + ' ' + dn)\n    else:\n        print('LDAP_MODIFY_ERR ' + str(c.result.get('description', c.result))[:200])\nexcept Exception as e:\n    print('LDAP_MODIFY_ERR ' + str(e)[:300])\n";
return internal_python_in_venv(venv, code);
