rule PowerShell_Encoded_Command : script
{
    meta:
        description = "PowerShell launched with a long Base64 -EncodedCommand payload"
        severity = "medium"
        note = "Admins and software deployment tools use -EncodedCommand too, but attackers favor it to hide intent"

    strings:
        $ps  = "powershell" ascii wide nocase
        $enc = /-e(nc|ncodedcommand)?[ \t]+[A-Za-z0-9+\/=]{20,}/ ascii nocase

    condition:
        $ps and $enc
}
