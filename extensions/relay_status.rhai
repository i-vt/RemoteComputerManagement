// relay_status.rhai - check relay progress (created account / captured auths).
// args: panel relay_id

let venv = "./data/ad_bridge";
let rid = args[1];
if rid == "" {
    return "ERROR usage: relay_status panel relay_id";
}
let b64_venv = internal_base64_encode(venv);
let b64_rid = internal_base64_encode(rid);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os\nvenv, rid = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_rid + "\")" + "\nlogf = os.path.join(venv, rid + '.log')\nif not os.path.exists(logf):\n    print('RELAY_STATUS_ERR no log'); sys.exit(0)\ndata = open(logf, errors='replace').read()\ncreated = 'Adding new computer' in data or 'successfully added' in data.lower() or 'Created' in data\nlines = [l for l in data.splitlines() if l.strip()]\nprint('RELAY_STATUS created=' + str(created) + ' lines=' + str(len(lines)))\nfor l in lines[-8:]:\n    print(l[:200])\n";
return internal_python_in_venv(venv, code);
