/*
BLUF: Detect the RCM stager, a small downloader that fetches the full
agent over HTTPS from /stage/<id>. Match on the staging request shape or
on the embedded default CA inside the stager binary.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: rcm_stager_pe for disk scans. rcm_staging_request_wire for carved
HTTP from pcaps, proxy logs, or TLS inspection output.
Note: the header pair x-stage-hmac plus x-stage-timestamp is a strong
signal on its own. Few tools use both names together.
*/

rule RCM_Stager_PE
{
    meta:
        description = "RCM stager binary: small PE that pulls the agent from /stage/<id> with HMAC-authenticated headers"
        confidence  = "high"
    strings:
        $req = "GET /stage/{} HTTP/1.1\r\nHost: {}\r\nx-stage-timestamp: {}\r\nx-stage-hmac: {}\r\nConnection: close"
        $h1  = "x-stage-hmac"
        $h2  = "x-stage-timestamp"
        $p1  = "/stage/"
        $ca1 = "MIIFOTCCAyGgAwIBAgIUcmTaIK52vehrlYHcMaSwX9Hc4RswDQYJKoZIhvcNAQEL"
    condition:
        uint16(0) == 0x5A4D and filesize < 400KB and
        ( $req or ( $h1 and $h2 and $p1 ) or ( $ca1 and $p1 ) )
}

rule RCM_Staging_Request_Wire
{
    meta:
        description = "RCM staging request on the wire: GET /stage/<id> carrying x-stage-timestamp and x-stage-hmac headers"
        confidence  = "very high"
    strings:
        $w1 = /GET \/stage\/[A-Za-z0-9_\-]+ HTTP\/1\.1/
        $w2 = "x-stage-timestamp:"
        $w3 = "x-stage-hmac:"
    condition:
        $w1 and $w2 and $w3
}

rule RCM_Staging_Header_Pair
{
    meta:
        description = "Looser variant for logs that keep headers but not the request line: the x-stage header pair"
        confidence  = "high"
    strings:
        $h1 = "x-stage-hmac:"
        $h2 = "x-stage-timestamp:"
    condition:
        $h1 and $h2
}
