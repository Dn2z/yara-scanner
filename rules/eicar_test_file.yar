rule EICAR_Test_File : test
{
    meta:
        description = "Detects the standard EICAR antivirus test string (harmless, used to test scanners)"
        severity = "info"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        // The EICAR spec says the file must start with the string and be tiny.
        $eicar at 0 and filesize < 200
}
