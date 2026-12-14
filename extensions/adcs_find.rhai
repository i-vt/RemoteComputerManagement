// adcs_find.rhai - certipy find (vulnerable templates etc.).
// args: panel domain dc_ip user secret [extra csv]

let venv = "./data/ad_bridge";
let domain = args[1];
let dcip = args[2];
let user = args[3];
let secret = args[4];
let extra = "";
if args.len() > 5 { extra = args[5]; }
if domain == "" || dcip == "" || user == "" {
    return "ERROR usage: adcs_find panel domain dc_ip user secret [extra]";
}
let b64_venv = internal_base64_encode(venv);
let b64_domain = internal_base64_encode(domain);
let b64_dcip = internal_base64_encode(dcip);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_extra = internal_base64_encode(extra);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, glob, subprocess\nvenv, domain, dcip, user, secret, extra = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_dcip + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_extra + "\")" + "\ncertipy = os.path.join(venv, 'bin', 'certipy')\nif not os.path.exists(certipy):\n    certipy = os.path.join(venv, 'bin', 'certipy-ad')\nif not os.path.exists(certipy):\n    print('ADCS_ERR certipy not installed - run ad_bridge_setup'); sys.exit(0)\ncmd = [certipy, 'find', '-dc-ip', dcip, '-u', user + '@' + domain]\nif secret.startswith('ccache:'):\n    principal = secret.split(':', 1)[1]\n    os.environ['KRB5CCNAME'] = os.path.join(venv, principal + '.ccache')\n    cmd += ['-k', '-no-pass']\nelif secret.startswith('rc4:'):\n    cmd += ['-hashes', ':' + secret[4:]]\nelif secret.startswith('aes256:'):\n    cmd += ['-aes', secret.split(':', 1)[1]]\nelse:\n    pw = secret[3:] if secret.startswith('pw:') else secret\n    cmd += ['-p', pw]\nfor kv in [x for x in extra.split(',') if x]:\n    if '=' in kv:\n        k, v = kv.split('=', 1); cmd += ['-' + k, v]\n    else:\n        cmd += ['-' + kv]\nr = subprocess.run(cmd, capture_output=True, text=True, timeout=180)\nout = (r.stdout or '')\nif 'ESC' in out or 'Template' in out:\n    print('ADCS_FIND_OK')\n    print(out[:2500])\nelse:\n    tail = (r.stderr or out).strip().splitlines()\n    print('ADCS_FIND_ERR ' + (tail[-1] if tail else 'no output')[:300])\n";
return internal_python_in_venv(venv, code);
