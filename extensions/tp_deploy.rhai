// tp_deploy.rhai - install a toolpack (.tpk pushed by the panel via chunked
// upload through any pivot chain). Optional E2E layer: when key_hex is given
// the tpk is AES-256-GCM (nonce||ct) encrypted for this edge; intermediate
// pivots only relayed ciphertext. Verifies sha256 before extracting.
// Installs under <cwd>/data/toolpacks/<name>/ and prints a manifest line.
// args: panel tpk_path key_hex name version sha256

let venv = "./data/ad_bridge";
let tpk = args[1];
let key = args[2];
let name = args[3];
let version = args[4];
let want_sha = args[5];
if tpk == "" || name == "" {
    return "ERROR usage: tp_deploy panel tpk_path key_hex name version sha256";
}
let b64_tpk = internal_base64_encode(tpk);
let b64_key = internal_base64_encode(key);
let b64_name = internal_base64_encode(name);
let b64_ver = internal_base64_encode(version);
let b64_sha = internal_base64_encode(want_sha);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import os, sys, tarfile, io, hashlib\n" + "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n" + "tpk_p, key, name, ver, want_sha = " + "_b64d(\"" + b64_tpk + "\")" + ", " + "_b64d(\"" + b64_key + "\")" + ", " + "_b64d(\"" + b64_name + "\")" + ", " + "_b64d(\"" + b64_ver + "\")" + ", " + "_b64d(\"" + b64_sha + "\")" + "\n" + "data = open(tpk_p, 'rb').read()\n" + "if key:\n" + "    data = AESGCM(bytes.fromhex(key)).decrypt(data[:12], data[12:], None)\n" + "sha = hashlib.sha256(data).hexdigest()\n" + "if want_sha and sha != want_sha:\n" + "    print('TPDEPLOY_ERR sha mismatch got=' + sha); sys.exit(0)\n" + "dest = os.path.join('data', 'toolpacks', name)\n" + "os.makedirs(dest, exist_ok=True)\n" + "try:\n" + "    tf = tarfile.open(fileobj=io.BytesIO(data), mode='r:*')\n" + "    tf.extractall(dest)\n" + "    kind = 'tar'\n" + "except Exception:\n" + "    open(os.path.join(dest, name), 'wb').write(data)\n" + "    kind = 'file'\n" + "print('TPDEPLOY_OK name=%s version=%s kind=%s sha256=%s path=%s' % (name, ver, kind, sha, dest))\n";
return internal_python_in_venv(venv, code);
