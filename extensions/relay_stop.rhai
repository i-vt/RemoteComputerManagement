// relay_stop.rhai - stop a relay listener.
// args: panel relay_id

let venv = "./data/ad_bridge";
let rid = args[1];
if rid == "" {
    return "ERROR usage: relay_stop panel relay_id";
}
let b64_venv = internal_base64_encode(venv);
let b64_rid = internal_base64_encode(rid);

let code = "import base64 as _b64\n" + "def _b64d(s):\n    return _b64.b64decode(s).decode()\n" + "import sys, os, signal\nvenv, rid = " + "_b64d(\"" + b64_venv + "\")" + ", " + "_b64d(\"" + b64_rid + "\")" + "\npidf = os.path.join(venv, rid + '.pid')\nif not os.path.exists(pidf):\n    print('RELAY_STOP_ERR no pidfile'); sys.exit(0)\npid = int(open(pidf).read().strip())\ntry:\n    os.killpg(os.getpgid(pid), signal.SIGTERM)\nexcept Exception:\n    try:\n        os.kill(pid, signal.SIGTERM)\n    except Exception:\n        pass\nos.remove(pidf)\nprint('RELAY_STOP_OK ' + rid)\n";
return internal_python_in_venv(venv, code);
