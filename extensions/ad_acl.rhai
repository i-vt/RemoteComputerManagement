// ad_acl.rhai - bloodyAD wrapper (ACL/attr/SPN/UPN ops, -k kerberos).
// args: panel dc domain user secret bloodyad_args_csv
// secret: pw:xxx | rc4:hex | ccache:PRINCIPAL (bloodyAD -k via KRB5CCNAME)

let venv = "./data/ad_bridge";
let dc = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let badargs = args[5];
if dc == "" || badargs == "" {
    return "ERROR usage: ad_acl panel dc domain user secret bloodyad_args_csv";
}
let b64_venv = internal_base64_encode(venv);
let b64_dc = internal_base64_encode(dc);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_badargs = internal_base64_encode(badargs);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, glob, subprocess, shlex\nvenv, dc, domain, user, secret, badargs = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_dc + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_badargs + "\")" + "\nba = glob.glob(os.path.join(venv, 'bin', 'bloodyAD'))\nif not ba:\n    print('ADACL_ERR bloodyAD not found - run ad_bridge_setup'); sys.exit(0)\nenv = dict(os.environ)\ncmd = [ba[0], '-d', domain, '--host', dc]\nif secret.startswith('ccache:'):\n    principal = secret.split(':', 1)[1]\n    env['KRB5CCNAME'] = os.path.join(venv, principal + '.ccache')\n    cmd += ['-u', user, '-k', 'ccache=' + env['KRB5CCNAME']]\nelif secret.startswith('rc4:'):\n    cmd += ['-u', user, '-p', ':'.join(['', secret[4:]]), '--hash'] if False else ['-u', user, '-p', secret[4:]]\nelse:\n    pw = secret[3:] if secret.startswith('pw:') else secret\n    cmd += ['-u', user, '-p', pw]\ncmd += shlex.split(badargs)\nr = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)\nout = (r.stdout or '').strip()\nerr = (r.stderr or '').strip()\nif r.returncode == 0:\n    print('ADACL_OK')\n    if out:\n        print(out[:2500])\nelse:\n    tail = (err or out).splitlines()\n    print('ADACL_ERR ' + (tail[-1] if tail else 'failed')[:300])\n";
return internal_python_in_venv(venv, code);
