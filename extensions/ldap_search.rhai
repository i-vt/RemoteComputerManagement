// ldap_search.rhai - raw LDAP search via ldap3 (simple bind).
// args: panel dc domain user secret base filter [attrs_csv]
// For Kerberos-only domains (E12-class) use ad_acl -k instead.

let venv = "./data/ad_bridge";
let dc = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let base = args[5];
let flt = args[6];
let attrs = "";
if args.len() > 7 { attrs = args[7]; }
if dc == "" || base == "" {
    return "ERROR usage: ldap_search panel dc domain user secret base filter [attrs]";
}
let b64_venv = internal_base64_encode(venv);
let b64_dc = internal_base64_encode(dc);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_base = internal_base64_encode(base);
let b64_flt = internal_base64_encode(flt);
let b64_attrs = internal_base64_encode(attrs);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys\nvenv, dc, domain, user, secret, base, flt, attrs = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_dc + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_base + "\")" + ", " + "_b64d(\"" + b64_flt + "\")" + ", " + "_b64d(\"" + b64_attrs + "\")" + "\ntry:\n    import ldap3\n    s = ldap3.Server(dc, port=389, get_info=ldap3.NONE)\n    if secret.startswith('rc4:'):\n        print('LDAP_ERR NTLM-hash bind not supported by ldap3 simple bind - use pw: or ad_acl'); sys.exit(0)\n    pw = secret[3:] if secret.startswith('pw:') else secret\n    who = user + '@' + domain if '@' not in user else user\n    c = ldap3.Connection(s, user=who, password=pw, authentication=ldap3.SIMPLE, auto_bind=True)\n    attr_list = [a for a in attrs.split(',') if a] or ldap3.ALL_ATTRIBUTES\n    ok = c.search(base, flt, attributes=attr_list)\n    if not ok:\n        print('LDAP_EMPTY ' + str(c.result.get('description', '')))\n    else:\n        print('LDAP_OK entries=' + str(len(c.entries)))\n        for e in c.entries[:20]:\n            print(e.entry_to_json()[:600])\nexcept Exception as e:\n    print('LDAP_ERR ' + str(e)[:300])\n";
return internal_python_in_venv(venv, code);
