/*
BLUF: These rules target the RCM features that do the most damage:
ransomware encryption, Defender tamper, DCSync, Kerberoast, the stealer,
the keylogger, HVNC, clipboard theft and poisoning, in-memory execution,
SMTP phishing lures, and self-delete gates.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: Rhai scripts, agent memory, agent binaries, and carved traffic.
The agent encrypts its strings at rest. The strings below are raw byte
literals in the source or output markers from the extensions. Expect
hits in memory and in script bodies more than on disk.
Pair any hit with the core rules in rcm_agent.yar before you escalate.
*/

rule RCM_HI_Ransomware_Native_API
{
    meta:
        description = "Ransomware simulation native calls: recursive and single-file encrypt, decrypt, per-run keygen"
        confidence  = "high"
    strings:
        $r1 = "internal_encrypt_recursive" wide ascii
        $r2 = "internal_decrypt_recursive" wide ascii
        $r3 = "internal_encrypt_file" wide ascii
        $r4 = "internal_decrypt_file" wide ascii
        $r5 = "internal_keygen" wide ascii
    condition:
        $r1 or $r2 or 2 of them
}

rule RCM_HI_AV_Tamper_Defender_PS
{
    meta:
        description = "Defender neuter block from the evasive persistence script: Set-MpPreference disables plus exclusion path"
        confidence  = "very high"
    strings:
        $a1 = "Set-MpPreference -DisableRealtimeMonitoring $true"
        $a2 = "Set-MpPreference -DisableBehaviorMonitoring $true"
        $a3 = "Set-MpPreference -DisableBlockAtFirstSeen $true"
        $a4 = "Set-MpPreference -DisableScriptScanning $true"
        $a5 = "Set-MpPreference -MAPSReporting Disabled"
        $a6 = "Add-MpPreference -ExclusionPath"
        $a7 = "DisableAntiSpyware"
    condition:
        2 of them
}

rule RCM_HI_DCSync_Impacket
{
    meta:
        description = "DCSync extension: impacket secretsdump in the ad_bridge venv with DCSYNC_OK output markers"
        confidence  = "very high"
    strings:
        $d1 = "secretsdump.py"
        $d2 = "DCSYNC_OK secrets="
        $d3 = "DCSYNC_ERR"
        $d4 = "-just-dc-user"
        $d5 = "ad_bridge_setup"
    condition:
        2 of them
}

rule RCM_HI_Kerberoast_Impacket
{
    meta:
        description = "Kerberoast extension: impacket GetUserSPNs with ROAST_OK markers and krb5tgs hash output"
        confidence  = "very high"
    strings:
        $k1 = "GetUserSPNs.py"
        $k2 = "ROAST_OK count="
        $k3 = "ROAST_EMPTY"
        $k4 = "$krb5tgs$"
        $k5 = "-request-user"
    condition:
        2 of them
}

rule RCM_HI_AD_Tool_Venv
{
    meta:
        description = "AD attack extensions that run impacket, certipy, bloodhound, or relay tools from the data/ad_bridge venv"
        confidence  = "medium high"
    strings:
        $v1 = "ad_bridge"
        $t1 = "certipy" nocase
        $t2 = "bloodhound" nocase
        $t3 = "ntlmrelay" nocase
        $t4 = "responder" nocase
        $t5 = "impacket" nocase
    condition:
        $v1 and 1 of ( $t* )
}

rule RCM_HI_Stealer_Collect
{
    meta:
        description = "Built-in stealer: stealer:collect command and STEALER_DUMP loot marker"
        confidence  = "very high"
    strings:
        $s1 = "stealer:collect"
        $s2 = "STEALER_DUMP:"
        $s3 = "STEALER_DUMP"
    condition:
        $s2 or $s3 or ( $s1 and filesize < 1MB )
}

rule RCM_HI_Keylogger_Hooks
{
    meta:
        description = "Keylogger: low-level keyboard and mouse hooks. SetWindowsHookExA is a raw byte literal in the agent, so this also fires on disk."
        confidence  = "high"
    strings:
        $h1 = "SetWindowsHookExA" wide ascii
        $h2 = "internal_keylog_start" wide ascii
        $h3 = "internal_keylog_dump" wide ascii
        $h4 = "KEYLOG_DUMP:" wide ascii
    condition:
        $h1 and 1 of ( $h2, $h3, $h4 )
}

rule RCM_HI_HVNC_Hidden_Desktop
{
    meta:
        description = "HVNC: CreateDesktopW plus the browser clone profile directories"
        confidence  = "high"
    strings:
        $w1 = "CreateDesktopW" wide ascii
        $w2 = "ChromeHvncData" wide ascii
        $w3 = "FirefoxHvncData" wide ascii
        $w4 = "EdgeHvncData" wide ascii
    condition:
        $w1 and 1 of ( $w2, $w3, $w4 )
}

rule RCM_HI_Clipboard_Thief_Poison
{
    meta:
        description = "Clipboard theft and poisoning extensions: capture, rewrite, and the native clipboard calls"
        confidence  = "high"
    strings:
        $c1 = "Stole content length:"
        $c2 = "Poisoning clipboard with:"
        $c3 = "internal_clipboard_get"
        $c4 = "internal_clipboard_set"
    condition:
        2 of them
}

rule RCM_HI_Memfd_Exec
{
    meta:
        description = "In-memory Linux execution: memfd exec natives with tmpfs staging under /dev/shm"
        confidence  = "high"
    strings:
        $m1 = /internal_memfd_exec[a-z_]*/
        $m2 = "/dev/shm"
        $m3 = "memfd"
        $m4 = "native_inject_spawn_early_bird"
    condition:
        $m1 and 1 of ( $m2, $m3, $m4 )
}

rule RCM_HI_Injection_Chain
{
    meta:
        description = "Process injection chain natives: APC, thread hijack, module stomping, early bird spawn"
        confidence  = "high"
    strings:
        $i1 = "native_inject_remote_apc"
        $i2 = "native_inject_remote_hijack"
        $i3 = "native_inject_module_stomping"
        $i4 = "native_inject_spawn_early_bird"
        $i5 = "native_inject_remote_create_thread"
        $i6 = "native_inject_spawn_advanced"
    condition:
        2 of them
}

rule RCM_HI_Phish_SMTP_Lure
{
    meta:
        description = "Phishing lure sender: unauthenticated SMTP on port 25 with UNC linkify, PHISH_OK markers"
        confidence  = "very high"
    strings:
        $p1 = "PHISH_OK sent_to="
        $p2 = "PHISH_PARTIAL refused="
        $p3 = "PHISH_ERR"
        $p4 = "smtplib.SMTP(smtp, 25"
        $p5 = "<a href=\"file://///"
    condition:
        2 of them
}

rule RCM_HI_SelfDelete_AntiAnalysis_Gates
{
    meta:
        description = "Build-time gate names decrypted in memory: self-delete on detection, anti-debug, dormancy, watchdog"
        confidence  = "medium"
        scan_scope  = "memory"
    strings:
        $g1 = "RCM_SELF_DELETE_ON_DETECTION" wide ascii
        $g2 = "RCM_ANTI_DEBUG" wide ascii
        $g3 = "RCM_DORMANCY_UNTIL" wide ascii
        $g4 = "RCM_DORMANCY_WAKE_FILE" wide ascii
        $g5 = "RCM_WATCHDOG_MAX_RESPAWNS" wide ascii
        $g6 = "RCM_SINGLE_INSTANCE" wide ascii
        $g7 = "RCM_AGENT_ALLOW_VM" wide ascii
    condition:
        2 of them
}
