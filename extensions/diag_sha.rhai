// diag_sha.rhai - sha256/len/head of a file (bytes via python)
// args: panel path
let p = args[1];
let b64_p = internal_base64_encode(p);
let code = "import base64 as _b64\n";
code = code + "import hashlib\n";
code = code + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n";
code = code + "p = _b64d(\"" + b64_p + "\")\n";
code = code + "d = open(p, 'rb').read()\n";
code = code + "print('SHA %s LEN %d HEAD %s' % (hashlib.sha256(d).hexdigest()[:16], len(d), d[:8].hex()))\n";
return internal_python_in_venv("./data/ad_bridge", code);
