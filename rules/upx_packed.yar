rule UPX_Packed_PE : packer pe
{
    meta:
        description = "Windows executable compressed with the UPX packer (UPX0/UPX1 sections)"
        severity = "low"
        note = "UPX is a legitimate compressor, but malware often uses it to shrink or hide its code"

    strings:
        $sec0 = "UPX0" ascii
        $sec1 = "UPX1" ascii

    condition:
        uint16(0) == 0x5A4D and $sec0 and $sec1
}
