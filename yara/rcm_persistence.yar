/*
BLUF: Detect artifacts that RCM persistence leaves on a host. The
Windows path drops a copy of the agent under %APPDATA%\Microsoft with a
label name, then points a Run key or scheduled task at it. The default
label is SystemUpdateHelper. The Linux path plants a systemd user unit.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: exported scheduled task XML, registry exports, planted unit files.
Note: the label is an operator argument. Custom labels defeat the
default-label rule. Keep the path pattern rules in play for that case.
*/

rule RCM_Persist_Windows_Task_Default_Label
{
    meta:
        description = "Exported scheduled task XML pointing at the RCM default dropped binary name"
        confidence  = "medium high"
    strings:
        $n1 = "SystemUpdateHelper"
        $n2 = "\\Microsoft\\SystemUpdateHelper"
        $n3 = "%APPDATA%\\Microsoft\\"
    condition:
        2 of them
}

rule RCM_Persist_Linux_Systemd_Unit
{
    meta:
        description = "systemd user unit that starts a binary from a hidden home directory, matching the RCM persistence layout"
        confidence  = "medium"
    strings:
        $u1 = "[Unit]" ascii
        $u2 = "[Service]" ascii
        $u3 = "WantedBy=default.target" ascii
        $u4 = /\.local\/bin\// ascii
    condition:
        $u1 and $u2 and $u3 and $u4 and filesize < 8KB
}
