/*
BLUF: Detect the RCM server, its audit database, and the builder tool on
operator infrastructure. These artifacts show up during incident response
on a seized host and during hunts for staging servers.
Source audit: github.com/i-vt/RemoteComputerManagement
Note: the audit database rule also matches a c2_audit.db copied off a
compromised server. The schema strings sit in clear inside the file.
*/

rule RCM_Server_Binary
{
    meta:
        description = "RCM C2 server binary: panel API routes, listener config keys, session plumbing"
        confidence  = "high"
    strings:
        $a1 = "/api/rcm/seal" ascii
        $a2 = "/api/rcm/verify" ascii
        $a3 = "/api/loot/zip" ascii
        $a4 = "/api/builder/build" ascii
        $a5 = "default_listener_port" ascii
        $a6 = "hvnc_udp_port" ascii
        $a7 = "registration_hmac_window_secs" ascii
        $a8 = "tls_client_auth" ascii
        $b1 = "private_rcm_computerid" ascii
        $b2 = "rcm_hib_forward" ascii
        $b3 = "rcm_regsweep" ascii
        $b4 = "custody.RCM.xml" ascii
        $b5 = "fingerprint.RCM.xml" ascii
        $b6 = "c2_audit.db" ascii
    condition:
        ( 3 of ( $a* ) and 1 of ( $b* ) ) or
        ( 2 of ( $a* ) and 3 of ( $b* ) )
}

rule RCM_Server_Audit_DB
{
    meta:
        description = "RCM audit database c2_audit.db: SQLite file with the RCM table set"
        confidence  = "high"
    strings:
        $hdr = "SQLite format 3"
        $t1  = "build_keys"
        $t2  = "client_outputs"
        $t3  = "auto_recon"
        $t4  = "operator_sessions"
        $t5  = "session_id_seq"
        $t6  = "CREATE TABLE IF NOT EXISTS listeners"
    condition:
        $hdr and 3 of ( $t* )
}

rule RCM_Builder_Binary
{
    meta:
        description = "RCM builder binary: build-time flag set and OPSEC options"
        confidence  = "high"
    strings:
        $f1 = "--self-delete-on-detection"
        $f2 = "--sandbox-policy"
        $f3 = "--ci-profile"
        $f4 = "--decoy-message"
        $f5 = "--allow-stable-leak"
        $f6 = "--valid-parents"
    condition:
        3 of them
}
