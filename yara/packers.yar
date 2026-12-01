/*
   Packers
   Author: Vicente Fernández Pérez
   Date:   2026-12-01
*/

rule SUSP_PE_UPX_Packed
{
    meta:
        description = "PE file packed with UPX (section names UPX0/UPX1). Packing alone is not malicious, but it hides imports and strings, so it is a good triage pivot."
        author      = "Vicente Fernández Pérez"
        date        = "2026-12-01"
        reference   = "https://attack.mitre.org/techniques/T1027/002/"
        severity    = "low"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        all of ($upx*)
}
