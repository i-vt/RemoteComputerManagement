/*
BLUF: Detect RCM agents on disk and in memory. Disk rules key on the
embedded default CA. Memory rules key on strings the agent decrypts at
runtime. The strcrypt layer hides on-disk strings, so a memory scan
catches agents that disk rules miss.
Source audit: github.com/i-vt/RemoteComputerManagement
Caveat: a custom cert build defeats the disk rules. The memory rules hold
as long as the agent runs.
*/

rule RCM_Agent_Win_PE_Default_Certs
{
    meta:
        description = "Windows RCM agent executable embedding the default pinned CA"
        confidence  = "high"
    strings:
        $ca1 = "MIIFOTCCAyGgAwIBAgIUcmTaIK52vehrlYHcMaSwX9Hc4RswDQYJKoZIhvcNAQEL"
        $ca2 = "1Q8tWE9oZvslfCwRHY3gHjqnKBsHiYnW09w1SelJ9aUj0bvOlQH1POtpYrmWfd8O"
        $cl1 = "MIIFWDCCA0CgAwIBAgIUOdWFoZMn9pNsWjWQ6zhB3n8KUCwwDQYJKoZIhvcNAQEL"
    condition:
        uint16(0) == 0x5A4D and 1 of them
}

rule RCM_Agent_Linux_ELF_Default_Certs
{
    meta:
        description = "Linux RCM agent ELF embedding the default pinned CA"
        confidence  = "high"
    strings:
        $ca1 = "MIIFOTCCAyGgAwIBAgIUcmTaIK52vehrlYHcMaSwX9Hc4RswDQYJKoZIhvcNAQEL"
        $ca2 = "1Q8tWE9oZvslfCwRHY3gHjqnKBsHiYnW09w1SelJ9aUj0bvOlQH1POtpYrmWfd8O"
        $cl1 = "MIIFWDCCA0CgAwIBAgIUOdWFoZMn9pNsWjWQ6zhB3n8KUCwwDQYJKoZIhvcNAQEL"
    condition:
        uint32(0) == 0x464c457f and 1 of them
}

rule RCM_Agent_Memory_Core
{
    meta:
        description = "RCM agent process memory: decrypted control strings, wire heartbeat, service name, sidecar artifacts"
        confidence  = "medium high"
    strings:
        $s1  = "ext:load" wide ascii
        $s2  = "{\"rcm_hb\":1}" wide ascii
        $s3  = "private_rcm_computerid" wide ascii
        $s4  = "\\.\\pipe\\" wide ascii
        $s5  = "RCMAgent" wide ascii
        $s6  = "internal_encrypt_recursive" wide ascii
        $s7  = "rcm_req_" wide ascii
        $s8  = ".RCM.xml" wide ascii
        $s9  = "custody.RCM.xml" wide ascii
        $s10 = "SMB:" wide ascii
    condition:
        3 of them
}

rule RCM_Agent_Memory_Evasion
{
    meta:
        description = "RCM agent memory during an evasion pass: AMSI and ETW patch targets, syscall names, unhook source"
        confidence  = "medium"
    strings:
        $e1 = "AmsiScanBuffer" wide ascii
        $e2 = "EtwEventWrite" wide ascii
        $e3 = "amsi.dll" wide ascii
        $e4 = "NtProtectVirtualMemory" wide ascii
        $e5 = "NtAllocateVirtualMemory" wide ascii
        $e6 = "NtWriteVirtualMemory" wide ascii
    condition:
        2 of them
}
