/*
BLUF: Detect RCM loot packages and chain-of-custody files. These appear
on the server under downloads/ and downloads.metadata/, and they travel
with any copied or exfiltrated package.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: incident response on operator hosts, exfil archives, file shares.
Note: the package layout is part of the RCM Data Collection spec. The
file names stay stable across builds.
*/

rule RCM_Loot_Package_Structure
{
    meta:
        description = "RCM loot package: custody chain, fingerprint, manifest, sidecar naming"
        confidence  = "high"
    strings:
        $x1 = "custody.RCM.xml"
        $x2 = "fingerprint.RCM.xml"
        $x3 = "manifest.RCM.xml"
        $x4 = ".RCM.xml"
        $x5 = "downloads.metadata"
        $x6 = "<custody" ascii
        $x7 = "chain-of-custody" nocase
        $x8 = "spec_version" ascii
    condition:
        3 of them
}

rule RCM_Custody_Sidecar_Body
{
    meta:
        description = "RCM XML sidecar content: custody envelope with event blocks and digests"
        confidence  = "medium high"
    strings:
        $c1 = "<custody" ascii
        $c2 = "</custody>" ascii
        $c3 = "<event" ascii
        $c4 = "sha256" nocase
    condition:
        $c1 and $c2 and $c3 and $c4
}
