// scanner.rhai - internal network port/HTTP reconnaissance.
//
// Usage:
// scanner <ip-prefix> [start] [end] [ports]
// scanner 10.0.0. -> .1-.254 on common ports
// scanner 10.0.0. 1 20 22,80,445 -> .1-.20 on the listed ports
//
// Port probe uses the native internal_tcp_connect; HTTP services get a
// title grab via internal_http_get. Everything is sequential and
// timeout-bounded - size the range to the dwell time you have.

if args.len() == 0 {
    return "Usage: scanner <ip-prefix> [start] [end] [ports]  (e.g. scanner 10.0.0. 1 254 22,80,443)";
}

let prefix = args[0];
let start  = if args.len() > 1 { parse_int(args[1]) } else { 1 };
let end    = if args.len() > 2 { parse_int(args[2]) } else { 254 };
if end < start { return "Error: end < start"; }
if end - start > 4096 { return "Error: range too large (max 4096 hosts)"; }

let ports = if args.len() > 3 { args[3] } else { "22,80,135,139,443,445,3389,5985,8080" };
let port_list = ports.split(",");
// basic sanity: drop empty/oversized port entries
let checked_ports = [];
for p in port_list {
    if p.len() > 0 && p.len() < 6 { checked_ports.push(p); }
}

let timeout_ms = 400;
let results = "=== SCAN " + prefix + start + ".." + end + " ports " + ports + " ===\n";
let live = 0;

for i in start..(end + 1) {
    let host = prefix + i;
    let open_ports = [];
    for p in checked_ports {
        let r = internal_tcp_connect(host, parse_int(p), timeout_ms);
        if r == "open" { open_ports.push(p); }
    }
    if open_ports.len() > 0 {
        live += 1;
        results += "[+] " + host + "  open: ";
        for p in open_ports { results += p + " "; }
        results += "\n";
        // HTTP title grab on the usual web ports
        for web in ["80", "8080", "8000"] {
            if open_ports.index_of(web) >= 0 {
                let body = internal_http_get("http://" + host + ":" + web + "/");
                if body.len() > 15 && !body.contains("Request Error") {
                    let t = body;
                    let ti = body.index_of("<title>");
                    if ti >= 0 {
                        let te = body.index_of("</title>");
                        if te > ti { t = body.sub_string(ti + 7, te); }
                    }
                    if t.len() > 80 { t = t.sub_string(0, 80); }
                    results += "    http://" + host + ":" + web + "  title: " + t + "\n";
                }
            }
        }
    }
}

results += "=== done: " + live + " live host(s) ===";
return results;
