/*
BLUF: Detect RCM hidden-VNC activity and related surveillance artifacts.
The HVNC module clones browser profiles into directories with fixed
HvncData suffixes so the hidden desktop can run its own browser session.
Those directory names also appear in memory and in the agent binary.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: file system hunts for clone profiles, memory scans, agent and
server binaries.
*/

rule RCM_HVNC_Clone_Profile_Dir
{
    meta:
        description = "HVNC browser clone profile directories: ChromeHvncData, EdgeHvncData, BraveHvncData, OperaHvncData, VivaldiHvncData, FirefoxHvncData"
        confidence  = "very high"
    strings:
        $h1 = "ChromeHvncData"
        $h2 = "EdgeHvncData"
        $h3 = "BraveHvncData"
        $h4 = "OperaHvncData"
        $h5 = "VivaldiHvncData"
        $h6 = "FirefoxHvncData"
    condition:
        1 of them
}

rule RCM_HVNC_Server_JSON
{
    meta:
        description = "RCM HVNC server channel fields: frame, clipboard, and desktop state keys"
        confidence  = "medium"
    strings:
        $j1 = "frames_seen" ascii
        $j2 = "clip_seq" ascii
        $j3 = "last_frame" ascii
        $j4 = "clipboard_buffered" ascii
        $j5 = "started_at" ascii
    condition:
        3 of them
}

rule RCM_Keylogger_Loot_Marker
{
    meta:
        description = "Keylogger dump marker KEYLOG_DUMP: in memory or saved loot files"
        confidence  = "high"
    strings:
        $m1 = "KEYLOG_DUMP:"
        $m2 = "internal_keylog_dump" wide ascii
        $m3 = "internal_keylog_start" wide ascii
    condition:
        $m1 or ( $m2 and $m3 )
}
