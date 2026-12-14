// smb_ls.rhai - list a remote directory over SMB.
// args: panel host share/path domain user secret mode(creds|ccache:PRINCIPAL) [port]

let venv = "./data/ad_bridge";
let host = args[1];
let path = args[2];
let domain = args[3];
let user = args[4];
let secret = args[5];
let mode = args[6];
let port = "445";
if args.len() > 7 && args[7] != "" { port = args[7]; }
if host == "" || path == "" || mode == "" {
    return "ERROR usage: smb_ls panel host share/path domain user secret mode [port]";
}
let b64_venv = internal_base64_encode(venv);
let b64_host = internal_base64_encode(host);
let b64_path = internal_base64_encode(path);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_mode = internal_base64_encode(mode);
let b64_port = internal_base64_encode(port);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import os, sys\nvenv, host, path, domain, user, secret, mode, port = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_host + "\")" + ", " + "_b64d(\"" + b64_path + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_mode + "\")" + ", " + "_b64d(\"" + b64_port + "\")" + "\ntry:\n    from impacket.smbconnection import SMBConnection\n    share, _, dpath = path.partition('/')\n    if mode.startswith('ccache'):\n        principal = mode.split(':', 1)[1] if ':' in mode else user\n        os.environ['KRB5CCNAME'] = os.path.join(venv, principal + '.ccache')\n        conn = SMBConnection(host, host, sess_port=int(port))\n        conn.kerberosLogin(user, '', domain=domain, kdcHost=host, useCache=True)\n    else:\n        conn = SMBConnection(host, host, sess_port=int(port))\n        if secret.startswith('rc4:'):\n            conn.login(user, '', domain=domain, nthash=secret[4:])\n        elif secret.startswith('aes256:') or secret.startswith('aes128:'):\n            conn.login(user, '', domain=domain, aesKey=secret.split(':', 1)[1])\n        else:\n            pw = secret[3:] if secret.startswith('pw:') else secret\n            conn.login(user, pw, domain=domain)\n    tid = conn.connectTree(share)\n    entries = []\n    for f in conn.listPath(share, dpath + '*'):\n        n = f.get_longname()\n        if n not in ('.', '..'):\n            entries.append(('D' if f.is_directory() else 'F') + ' ' + n + ('' if f.is_directory() else ' %d' % f.get_filesize()))\n    print('SMB_LS_OK count=' + str(len(entries)))\n    print('\\n'.join(entries[:200]))\nexcept Exception as e:\n    print('SMB_LS_ERR ' + str(e)[:300])\n";
return internal_python_in_venv(venv, code);
