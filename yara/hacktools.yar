/*
   Credential-theft tooling
   Author: Vicente Fernández Pérez
   Date:   2026-12-01
*/

rule HKTL_Mimikatz_Strings
{
    meta:
        description = "Strings of Mimikatz or of tools built from its source code."
        author      = "Vicente Fernández Pérez"
        date        = "2026-12-01"
        reference   = "https://attack.mitre.org/software/S0002/"
        severity    = "high"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "lsadump::sam" ascii wide nocase
        $s3 = "privilege::debug" ascii wide nocase
        $s4 = "gentilkiwi" ascii wide nocase
        $s5 = "mimikatz" ascii wide nocase
    condition:
        2 of them
}
