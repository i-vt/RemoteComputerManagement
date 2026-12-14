// kerb_gettgt.rhai - getTGT via impacket examples CLI.
// args: panel domain user secret(pw:|rc4:|aes256:) kdc [port]

let venv = "./data/ad_bridge";
let domain = args[1];
let user = args[2];
let secret = args[3];
let kdc = args[4];
let kport = "88";
if args.len() > 5 && args[5] != "" { kport = args[5]; }
if domain == "" || user == "" || secret == "" || kdc == "" {
    return "ERROR usage: kerb_gettgt panel domain user secret(pw:|rc4:|aes256:) kdc [port]";
}
let b64_venv = internal_base64_encode(venv);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_kdc = internal_base64_encode(kdc);
let b64_kport = internal_base64_encode(kport);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, glob, subprocess\nvenv, domain, user, secret, kdc, kport = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_kdc + "\")" + ", " + "_b64d(\"" + b64_kport + "\")" + "\nex = glob.glob(os.path.join(venv, 'bin', 'getTGT.py'))\nif not ex:\n    print('GETTGT_ERR impacket examples not found - run ad_bridge_setup first'); sys.exit(0)\nccache = os.path.join(venv, user + '.ccache')\nenv = dict(os.environ); env['KRB5CCNAME'] = ccache\n# impacket 0.13: plaintext secret rides inside the identity string\nif secret.startswith('rc4:'):\n    cmd = [sys.executable, ex[0], domain + '/' + user, '-hashes', ':' + secret[4:], '-dc-ip', kdc]\nelif secret.startswith('aes256:') or secret.startswith('aes128:'):\n    cmd = [sys.executable, ex[0], domain + '/' + user, '-aesKey', secret.split(':', 1)[1], '-dc-ip', kdc]\nelse:\n    pw = secret[3:] if secret.startswith('pw:') else secret\n    cmd = [sys.executable, ex[0], domain + '/' + user + ':' + pw, '-dc-ip', kdc]\nr = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)\nproduced = None\nif os.path.exists(ccache):\n    produced = ccache\nelse:\n    cands = sorted(glob.glob(user + '*.ccache') + glob.glob('*.ccache'), key=os.path.getmtime, reverse=True)\n    if cands:\n        import shutil\n        shutil.move(cands[0], ccache)\n        produced = ccache\nif r.returncode == 0 and produced:\n    print('GETTGT_OK ccache=' + produced)\nelse:\n    tail = (r.stderr or r.stdout or '').strip().splitlines()\n    print('GETTGT_ERR ' + (tail[-1] if tail else 'no output')[:300])\n";
return internal_python_in_venv(venv, code);
