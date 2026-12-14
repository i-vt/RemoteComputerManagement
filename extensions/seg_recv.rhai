// seg_recv.rhai - store-and-pass EDGE endpoint: reassemble a segmented file.
// Segments arrive AES-256-GCM encrypted (nonce||ct), stored as b64 text in
// the edge vault; only the edge holds the key. Decrypts in order, verifies
// sha256, then securely erases every local vault segment.
// args: panel vault_dir out_path key_hex tokens_csv sizes_csv sha256

let venv = "./data/ad_bridge";
let vault = args[1];
let out_path = args[2];
let key = args[3];
let tokens = args[4];
let sizes = args[5];
let want_sha = args[6];
if vault == "" || out_path == "" || key == "" || tokens == "" {
    return "ERROR usage: seg_recv panel vault_dir out_path key_hex tokens_csv sizes_csv sha256";
}
let b64_vault = internal_base64_encode(vault);
let b64_out = internal_base64_encode(out_path);
let b64_key = internal_base64_encode(key);
let b64_tokens = internal_base64_encode(tokens);
let b64_sizes = internal_base64_encode(sizes);
let b64_sha = internal_base64_encode(want_sha);

let code = "import base64 as _b64\n";
code = code + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n";
code = code + "import os, sys, hashlib\n";
code = code + "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n";
code = code + "vault, out_p, key, tokens, sizes, want_sha = ";
code = code + "_b64d(\"" + b64_vault + "\")" + ", " + "_b64d(\"" + b64_out + "\")" + ", ";
code = code + "_b64d(\"" + b64_key + "\")" + ", " + "_b64d(\"" + b64_tokens + "\")" + ", ";
code = code + "_b64d(\"" + b64_sizes + "\")" + ", " + "_b64d(\"" + b64_sha + "\")\n";
code = code + "toks = tokens.split(',')\n";
code = code + "key_b = bytes.fromhex(key)\n";
code = code + "aes = AESGCM(key_b)\n";
code = code + "h = hashlib.sha256()\n";
code = code + "total = 0\n";
code = code + "done = 0\n";
code = code + "dbg = []\n";
code = code + "with open(out_p, 'wb') as out:\n";
code = code + "    for t in toks:\n";
code = code + "        p = os.path.join(vault, t)\n";
code = code + "        if not os.path.exists(p):\n";
code = code + "            print('SEG_RECV_ERR missing ' + t); sys.exit(0)\n";
code = code + "        _c = open(p, 'rb').read()\n";
code = code + "        dbg.append('%s:%d:%s' % (t, len(_c), hashlib.sha256(_c).hexdigest()[:8]))\n";
code = code + "        try:\n";
code = code + "            raw = _b64.b64decode(_c, validate=True)\n";
code = code + "        except Exception:\n";
code = code + "            raw = _c\n";
code = code + "        try:\n";
code = code + "            pt = aes.decrypt(raw[:12], raw[12:], None)\n";
code = code + "        except Exception as e:\n";
code = code + "            print('SEG_RECV_ERR decrypt ' + t + ' rawlen=%d head=%s :: %s :: %s' % (len(raw), raw[:6].hex(), str(e), ' '.join(dbg)))\n";
code = code + "            sys.exit(0)\n";
code = code + "        out.write(pt)\n";
code = code + "        h.update(pt)\n";
code = code + "        total += len(pt)\n";
code = code + "        done += 1\n";
code = code + "sha = h.hexdigest()\n";
code = code + "if want_sha and sha != want_sha:\n";
code = code + "    print('SEG_RECV_ERR sha mismatch got=' + sha + ' want=' + want_sha + ' :: ' + ' '.join(dbg))\n";
code = code + "    sys.exit(0)\n";
code = code + "erased = 0\n";
code = code + "for t in toks:\n";
code = code + "    p = os.path.join(vault, t)\n";
code = code + "    try:\n";
code = code + "        n = os.path.getsize(p)\n";
code = code + "        with open(p, 'r+b') as f:\n";
code = code + "            block = os.urandom(min(n, 65536))\n";
code = code + "            left = n\n";
code = code + "            while left > 0:\n";
code = code + "                w = min(left, len(block)); f.write(block[:w]); left -= w\n";
code = code + "            f.truncate(0)\n";
code = code + "        os.remove(p)\n";
code = code + "        erased += 1\n";
code = code + "    except Exception:\n";
code = code + "        pass\n";
code = code + "print('SEG_RECV_OK segments=%d bytes=%d sha256=%s erased=%d path=%s' % (done, total, sha, erased, out_p))\n";
return internal_python_in_venv(venv, code);
