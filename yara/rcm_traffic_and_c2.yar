/*
BLUF: Detect RCM C2 traffic in pcaps, proxy logs, and TLS inspection
output. The framework ships 5 malleable profiles and 8 fallback templates
with static placeholder values. The HTTP transport also has fixed
endpoints that profiles do not change.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: carved HTTP bodies, proxy and TLS logs, extracted objects.
Note: an operator can edit profiles and templates. These rules target the
shipped defaults. The register endpoint and session token header are the
most stable items in this file.
*/

rule RCM_C2_HTTP_Register
{
    meta:
        description = "RCM HTTP(S) transport registration: POST /register with the X-Session-Token header pattern"
        confidence  = "high"
    strings:
        $r1 = "POST /register"
        $r2 = "X-Session-Token:"
        $r3 = "x-session-token:"
    condition:
        $r1 and ( $r2 or $r3 )
}

rule RCM_C2_Heartbeat_Frame
{
    meta:
        description = "RCM heartbeat frame: exact JSON body used on raw transports"
        confidence  = "high"
    strings:
        $hb = "{\"rcm_hb\":1}"
    condition:
        $hb
}

rule RCM_Traffic_Malleable_Defaults
{
    meta:
        description = "Static placeholder values from the 5 shipped malleable profiles (amazon, cloudflare DoH, google drive, jquery cdn, slack)"
        confidence  = "medium"
    strings:
        $t1  = "KINDLE_DX_001"
        $t2  = "X-Amz-Date: 20250101T000000Z"
        $t3  = "&device_id=KINDLE_DX_001"
        $t4  = "xoxp-1234567890-1234567890-1234567890-ab123cd456"
        $t5  = "\"channel\":\"C12345678\",\"text\":\""
        $t5b = "\\\"channel\\\":\\\"C12345678\\\",\\\"text\\\":\\\""
        $t6  = "ya29.a0AfH6SM"
        $t7  = "multipart/related; boundary=foo_bar_baz"
        $t8  = "X-Goog-Upload-Protocol: multipart"
        $t9  = "var _0x5a1b = \""
        $t10 = "jquery.org/license */\nvar _0x5a1b"
        $t10b = "*/\\nvar _0x5a1b"
        $t11 = "Accept: application/dns-message"
        $t11b = "application/dns-message"
    condition:
        2 of them
}

rule RCM_Traffic_Fallback_Defaults
{
    meta:
        description = "Static user agents, paths, and decoy host from the 8 shipped fallback templates"
        confidence  = "medium"
    strings:
        $f1 = "Microsoft-Delivery-Optimization/10.0"
        $f2 = "Microsoft BITS/7.8"
        $f3 = "Mozilla/5.0 (compatible; ImageFetcher/2.0)"
        $f4 = "/api/v1/delivery/check"
        $f5 = "/api/v1/delivery/report"
        $f6 = "/windowsupdate/v6/check"
        $f7 = "/windowsupdate/v6/report"
        $f8 = "updates.microsoft-services.com"
        $f9 = "/api/v2/telemetry"
        $f10 = "/images/pixel.png"
    condition:
        2 of them
}
