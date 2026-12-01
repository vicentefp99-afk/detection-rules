/*
   Ransomware artefacts
   Author: Vicente Fernández Pérez
   Date:   2026-12-01
*/

rule SUSP_Ransom_Note_Generic
{
    meta:
        description = "Generic ransom note in English or Spanish: says files were encrypted and asks for payment or contact over Tor."
        author      = "Vicente Fernández Pérez"
        date        = "2026-12-01"
        reference   = "https://attack.mitre.org/techniques/T1486/"
        severity    = "high"
    strings:
        $enc_en1 = "files have been encrypted" ascii wide nocase
        $enc_en2 = "files are encrypted" ascii wide nocase
        $enc_es1 = "archivos han sido cifrados" ascii wide nocase
        $enc_es2 = "archivos han sido encriptados" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = ".onion" ascii wide nocase
        $pay3 = "tor browser" ascii wide nocase
        $pay4 = "decrypt" ascii wide nocase
        $pay5 = "descifrar" ascii wide nocase
        $pay6 = "monero" ascii wide nocase
    condition:
        filesize < 200KB and any of ($enc*) and 2 of ($pay*)
}
