/*
BLUF: Detect RCM by its pinned certificate authority. Every agent, stager,
and the server embed the CA material at build time. This is the strongest
static signal in a default build.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: any file. Works on binaries, memory dumps, and key material copied
off an operator host.
Caveat: an operator who runs gen_certs.sh or a per-build cert swap changes
these bytes. Fall back to the agent, stager, and traffic rules then.
*/

rule RCM_Cert_CA_Default
{
    meta:
        description = "RCM default CA certificate (certs/ca.crt) embedded as PEM"
        confidence  = "very high"
    strings:
        $ca1 = "MIIFOTCCAyGgAwIBAgIUcmTaIK52vehrlYHcMaSwX9Hc4RswDQYJKoZIhvcNAQEL"
        $ca2 = "1Q8tWE9oZvslfCwRHY3gHjqnKBsHiYnW09w1SelJ9aUj0bvOlQH1POtpYrmWfd8O"
        $ca3 = "1rbBLvvULRFKl8uJPxuUbuDMjqfR+5mr/5AWBqnV3fmOkV9wxj2AOwYQKL4ZBpB+"
    condition:
        2 of them
}

rule RCM_Cert_Client_Default
{
    meta:
        description = "RCM default client certificate (certs/client.crt) embedded as PEM, used for mTLS"
        confidence  = "very high"
    strings:
        $cl1 = "MIIFWDCCA0CgAwIBAgIUOdWFoZMn9pNsWjWQ6zhB3n8KUCwwDQYJKoZIhvcNAQEL"
        $cl2 = "5TXFcLDO/8Ecb7T2wcpHTD1d4D5Q3BDWih1q+5HSq1fntfRnd7BLALTpW32FBx1Y"
        $cl3 = "BZQGNDvBsU+TP5ARtBiI4VsViYMcb70qXvLIOaZttfmhiOovSPuXQyFEVoa+zaU3"
    condition:
        2 of them
}

rule RCM_Cert_Server_Default
{
    meta:
        description = "RCM default server certificate (certs/server.crt, CN=rcm-server) embedded as PEM"
        confidence  = "very high"
    strings:
        $sv1 = "MIIFmjCCA4KgAwIBAgIUOdWFoZMn9pNsWjWQ6zhB3n8KUCswDQYJKoZIhvcNAQEL"
        $sv2 = "KJ1a9Iyff2tJMv+5gWQJiJrmG4RxSzs3Ij2Zr4uoM99qSVcn/8ChiHSpqBolihh3"
    condition:
        2 of them
}

rule RCM_Cert_Identity
{
    meta:
        description = "RCM certificate identity: CN=RCM-CA issuer with O=RCM, or CN=rcm-server subject, in DER or text form"
        confidence  = "high"
    strings:
        $cn_ca = "RCM-CA" ascii wide
        $cn_srv = "rcm-server" ascii wide
        /* DER: OID 2.5.4.10 (organizationName) followed by length 3 and "RCM" */
        $o_rcm = { 06 03 55 04 0a 03 52 43 4d }
    condition:
        $cn_ca and ( $o_rcm or $cn_srv )
}
