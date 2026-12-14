// ad_bridge_setup.rhai - prepare the Python bridge with panel-staged wheels (offline).
// args[0] = panel base URL. Idempotent.

let panel = args[0];
if panel == "" {
    return "ERROR: args[0] must be the panel base URL (http://host:8080)";
}
let venv = "./data/ad_bridge";
if internal_venv_exists(venv) == "false" {
    let r = internal_venv_create(venv);
    if r.contains("Error") {
        return "ERROR venv create: " + r;
    }
}
let findlinks = panel + "/wheelhouse/";
let b64_venv = internal_base64_encode(venv);
let b64_findlinks = internal_base64_encode(findlinks);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, json, subprocess, os\nvenv = " + "_b64d(\"" + b64_venv + "\")" + "\nfindlinks = " + "_b64d(\"" + b64_findlinks + "\")" + "\npkgs = ['impacket', 'ldap3', 'minikerberos', 'pywinrm', 'requests-ntlm', 'bloodyAD', 'certipy-ad', 'pypykatz', 'bloodhound', 'dnspython', 'cryptography']\npip = os.path.join(venv, 'bin', 'pip')\nsubprocess.run([sys.executable, '-m', 'ensurepip', '--upgrade'], capture_output=True)\nmissing = []\nfor p in pkgs:\n    name = p.split('=')[0].split('>')[0].split('<')[0].split('[')[0].strip()\n    r = subprocess.run([pip, 'show', name], capture_output=True, text=True)\n    if r.returncode != 0:\n        missing.append(p)\nif missing:\n    r = subprocess.run([pip, 'install', '--quiet', '--no-index', '--trusted-host', '38.60.247.75', '--find-links', findlinks] + missing,\n                       capture_output=True, text=True)\n    if r.returncode != 0:\n        print('BRIDGE_ERR ' + r.stderr[-400:])\n        sys.exit(0)\nprint('BRIDGE_OK venv=' + venv + ' newly_installed=' + str(len(missing)))\n";
return internal_python_in_venv(venv, code);
