// winrm_exec.rhai - WinRM command via pywinrm.
// args: panel host domain user secret cmdline [ntlm|kerberos]

let venv = "./data/ad_bridge";
let host = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let cmdline = args[5];
let authmode = "ntlm";
if args.len() > 6 && args[6] != "" { authmode = args[6]; }
if host == "" || cmdline == "" {
    return "ERROR usage: winrm_exec panel host domain user secret cmdline [ntlm|kerberos]";
}
let b64_venv = internal_base64_encode(venv);
let b64_host = internal_base64_encode(host);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_cmdline = internal_base64_encode(cmdline);
let b64_authmode = internal_base64_encode(authmode);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import os, sys\nvenv, host, domain, user, secret, cmdline, authmode = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_host + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_cmdline + "\")" + ", " + "_b64d(\"" + b64_authmode + "\")" + "\ntry:\n    import winrm\n    if authmode == 'kerberos':\n        os.environ['KRB5CCNAME'] = os.path.join(venv, user + '.ccache')\n        realm = domain.upper()\n        s = winrm.Session(host, auth=(user + '@' + realm, ''), transport='kerberos', server_cert_validation='ignore')\n    else:\n        if secret.startswith('rc4:'):\n            s = winrm.Session(host, auth=(domain + '\\\\' + user, secret[4:]), server_cert_validation='ignore')\n        else:\n            pw = secret[3:] if secret.startswith('pw:') else secret\n            s = winrm.Session(host, auth=(domain + '\\\\' + user, pw), server_cert_validation='ignore')\n    parts = cmdline.split(' ', 1)\n    r = s.run_cmd(parts[0], parts[1].split(' ') if len(parts) > 1 else [])\n    out = r.std_out.decode(errors='replace') if isinstance(r.std_out, bytes) else (r.std_out or '')\n    err = r.std_err.decode(errors='replace') if isinstance(r.std_err, bytes) else (r.std_err or '')\n    print('WINRM_OK status=' + str(r.status_code))\n    if out:\n        print(out)\n    if err:\n        print('STDERR: ' + err[:400])\nexcept Exception as e:\n    print('WINRM_ERR ' + str(e)[:300])\n";
return internal_python_in_venv(venv, code);
