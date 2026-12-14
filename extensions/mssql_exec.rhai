// mssql_exec.rhai - MSSQL batch via impacket mssqlclient.py (win auth).
// args: panel host domain user secret sql_batch
// For linked-server pivots pass the full T-SQL (exec_as_login/use_link
// must be re-established per batch - B3).

let venv = "./data/ad_bridge";
let host = args[1];
let domain = args[2];
let user = args[3];
let secret = args[4];
let sql = args[5];
if host == "" || sql == "" {
    return "ERROR usage: mssql_exec panel host domain user secret sql_batch";
}
let b64_venv = internal_base64_encode(venv);
let b64_host = internal_base64_encode(host);
let b64_domain = internal_base64_encode(domain);
let b64_user = internal_base64_encode(user);
let b64_secret = internal_base64_encode(secret);
let b64_sql = internal_base64_encode(sql);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, glob, subprocess\nvenv, host, domain, user, secret, sql = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_host + "\")" + ", " + "_b64d(\"" + b64_domain + "\")" + ", " + "_b64d(\"" + b64_user + "\")" + ", " + "_b64d(\"" + b64_secret + "\")" + ", " + "_b64d(\"" + b64_sql + "\")" + "\nex = glob.glob(os.path.join(venv, 'bin', 'mssqlclient.py'))\nif not ex:\n    print('MSSQL_ERR mssqlclient.py not found - run ad_bridge_setup'); sys.exit(0)\npw = secret[3:] if secret.startswith('pw:') else secret\ncmd = [sys.executable, ex[0], domain + '/' + user + ':' + pw + '@' + host, '-windows-auth', '-q', sql]\nr = subprocess.run(cmd, capture_output=True, text=True, timeout=120)\nout = (r.stdout or '').strip()\nif out and 'SQL>' not in out[-200:]:\n    print('MSSQL_OK')\n    print(out[:2500])\nelif out:\n    print('MSSQL_OK')\n    print(out[:2500])\nelse:\n    tail = (r.stderr or '').strip().splitlines()\n    print('MSSQL_ERR ' + (tail[-1] if tail else 'no output')[:300])\n";
return internal_python_in_venv(venv, code);
