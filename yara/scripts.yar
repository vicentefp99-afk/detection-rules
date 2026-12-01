/*
   Malicious script content
   Author: Vicente Fernández Pérez
   Date:   2026-12-01
*/

rule SUSP_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell script that downloads content and executes it in memory (download cradle)."
        author      = "Vicente Fernández Pérez"
        date        = "2026-12-01"
        reference   = "https://attack.mitre.org/techniques/T1059/001/"
        severity    = "medium"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $dl5 = "Start-BitsTransfer" ascii wide nocase
        $ex1 = "IEX" ascii wide
        $ex2 = "Invoke-Expression" ascii wide nocase
        $ex3 = "FromBase64String" ascii wide nocase
        $ex4 = "Reflection.Assembly" ascii wide nocase
    condition:
        filesize < 1MB and any of ($dl*) and any of ($ex*)
}

rule SUSP_VBA_AutoExec_Shell
{
    meta:
        description = "VBA macro source (e.g. olevba output) that runs automatically and launches a process or a shell object."
        author      = "Vicente Fernández Pérez"
        date        = "2026-12-01"
        reference   = "https://attack.mitre.org/techniques/T1204/002/"
        severity    = "high"
    strings:
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Document_Open" ascii nocase
        $auto3 = "Workbook_Open" ascii nocase
        $auto4 = "Auto_Open" ascii nocase
        $exec1 = "Shell(" ascii nocase
        $exec2 = "WScript.Shell" ascii nocase
        $exec3 = "CreateObject" ascii nocase
        $exec4 = "powershell" ascii nocase
        $exec5 = "Run " ascii nocase
    condition:
        any of ($auto*) and 2 of ($exec*)
}
