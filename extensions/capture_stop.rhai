// capture_stop.rhai - stop a capture listener.
// args: panel capture_id

let venv = "./data/ad_bridge";
let cid = args[1];
if cid == "" {
    return "ERROR usage: capture_stop panel capture_id";
}
let b64_venv = internal_base64_encode(venv);
let b64_cid = internal_base64_encode(cid);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, signal\nvenv, cid = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_cid + "\")" + "\npidf = os.path.join(venv, cid + '.pid')\nif not os.path.exists(pidf):\n    print('CAPTURE_STOP_ERR no pidfile'); sys.exit(0)\npid = int(open(pidf).read().strip())\ntry:\n    os.killpg(os.getpgid(pid), signal.SIGTERM)\nexcept Exception:\n    try:\n        os.kill(pid, signal.SIGTERM)\n    except Exception:\n        pass\nos.remove(pidf)\nprint('CAPTURE_STOP_OK ' + cid)\n";
return internal_python_in_venv(venv, code);
