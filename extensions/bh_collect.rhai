// bh_collect.rhai - BloodHound collection (bloodhound Python pkg).
// args: panel dc domain user secret [collection_method]
// Zip lands in the venv dir; import into BloodHound CE by the operator.

let venv = "./data/ad_bridge";
let dc = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let method = "Default";
if args.len() > 5 && args[5] != "" { method = args[5]; }
if dc == "" || domain == "" || user == "" {
    return "ERROR usage: bh_collect panel dc domain user secret [method]";
}
let b64_venv = internal_base64_encode(venv);
let b64_dc = internal_base64_encode(dc);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_method = internal_base64_encode(method);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, glob, subprocess\nvenv, dc, domain, user, secret, method = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_dc + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_method + "\")" + "\nbh = None\nfor c in ['bloodhound-python', 'bloodhound']:\n    p = os.path.join(venv, 'bin', c)\n    if os.path.exists(p):\n        bh = p\nif not bh:\n    print('BH_ERR bloodhound not installed - run ad_bridge_setup'); sys.exit(0)\npw = secret[3:] if secret.startswith('pw:') else secret\ncmd = [bh, '-d', domain, '-dc', dc, '-u', user, '-p', pw, '-c', method, '--zip']\nr = subprocess.run(cmd, capture_output=True, text=True, timeout=600)\nzips = sorted(glob.glob('*.zip'), key=os.path.getmtime)\nif zips:\n    print('BH_OK zip=' + os.path.abspath(zips[-1]))\nelse:\n    tail = (r.stderr or r.stdout or '').strip().splitlines()\n    print('BH_ERR ' + (tail[-1] if tail else 'no zip')[:300])\n";
return internal_python_in_venv(venv, code);
