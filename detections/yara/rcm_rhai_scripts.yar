/*
BLUF: Detect RCM Rhai scripts, on disk and in transit. RCM pushes agent
work as Rhai extension scripts and runs server work as Rhai modules. The
scripts carry the same native API calls, so script content is a stable
signal even when the transport changes.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: staged toolpack directories, extension files crossing email or
proxy, in-memory script bodies, and repos cloned to operator hosts.
Note: the ransomware-simulation, clipper, and persistence rules also fire
on the server-side modules directory. That is expected.
*/

rule RCM_Rhai_Extension_API
{
    meta:
        description = "Rhai script that calls the RCM native extension API"
        confidence  = "medium high"
    strings:
        $a1 = "send_c2_command" nocase
        $a2 = "send_c2_extension" nocase
        $a3 = "random_hex_key" nocase
        $a4 = "internal_encrypt_recursive" nocase
        $a5 = "internal_keylog_start" nocase
    condition:
        filesize < 512KB and 2 of them
}

rule RCM_Rhai_Ransomware_Sim
{
    meta:
        description = "RCM ransomware simulation set: recursive encrypt with a per-run key, plus matching decrypt modules"
        confidence  = "high"
    strings:
        $r1 = "Ransomware simulation"
        $r2 = "Encryption key for this run"
        $r3 = "internal_encrypt_recursive"
        $r4 = "Recursive Encryption"
        $r5 = "decrypt_all_windows"
        $r6 = "recursive_lock"
    condition:
        2 of them
}

rule RCM_Rhai_Clipper
{
    meta:
        description = "RCM clipboard clipper script: watches the clipboard and rewrites matching content"
        confidence  = "high"
    strings:
        $c1 = "regex clipboard clipper"
        $c2 = "clipper <duration_secs> <interval_ms>"
        $c3 = "first matching rule wins"
        $c4 = "operator-supplied regex"
    condition:
        2 of them
}

rule RCM_Rhai_Persistence
{
    meta:
        description = "RCM persistence scripts: stable_drop copy step and planted-task markers"
        confidence  = "high"
    strings:
        $p1 = "stable_drop"
        $p2 = "already_persisted"
        $p3 = "SystemUpdateHelper"
        $p4 = "stable_binary"
    condition:
        ( $p1 and $p2 ) or ( $p3 and 1 of ( $p1, $p4 ) )
}

rule RCM_Rhai_AD_Attack
{
    meta:
        description = "RCM Active Directory attack extensions: DCSync, Kerberoast, PrinterBug coercion, ADCS abuse"
        confidence  = "medium high"
    strings:
        $d1 = "dcsync" nocase
        $d2 = "kerberoast" nocase
        $d3 = "printerbug" nocase
        $d4 = "ADCS" nocase
        $d5 = "DCSync"
    condition:
        2 of them
}

rule RCM_Rhai_Keylogger
{
    meta:
        description = "RCM keylogger script or native calls, including the KEYLOG_DUMP loot marker"
        confidence  = "high"
    strings:
        $k1 = "internal_keylog_start"
        $k2 = "KEYLOG_DUMP:"
        $k3 = "internal_keylog_dump"
    condition:
        2 of them
}
