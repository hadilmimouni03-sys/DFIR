rule Base64_PE_Header
{
    meta:
        description = "Base64-encoded PE header, common in fileless loaders"
    strings:
        $a = "TVqQAAMAAAAEAAAA" ascii wide
        $b = "TVpQAAIAAAAEAA" ascii wide
    condition:
        any of them
}

rule PowerShell_Suspicious
{
    meta:
        description = "PowerShell download or encoded execution patterns"
    strings:
        $a = "FromBase64String" ascii wide nocase
        $b = "DownloadString" ascii wide nocase
        $c = "Invoke-Expression" ascii wide nocase
        $d = "-EncodedCommand" ascii wide nocase
        $e = "-WindowStyle Hidden" ascii wide nocase
        $f = "IEX" ascii wide
    condition:
        2 of them
}

rule Credential_Dumping_Strings
{
    meta:
        description = "Strings associated with credential dumping tools"
    strings:
        $a = "sekurlsa" ascii wide nocase
        $b = "gentilkiwi" ascii wide nocase
        $c = "logonpasswords" ascii wide nocase
        $d = "lsadump" ascii wide nocase
    condition:
        any of them
}

rule UPX_Packed
{
    meta:
        description = "UPX packer sections"
    strings:
        $a = "UPX0"
        $b = "UPX1"
        $c = "UPX!"
    condition:
        2 of them
}