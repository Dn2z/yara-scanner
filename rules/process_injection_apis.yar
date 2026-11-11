rule Process_Injection_API_Trio : pe injection
{
    meta:
        description = "Windows executable referencing the classic remote process injection API trio"
        severity = "medium"
        note = "Heuristic only: debuggers, game overlays and some security tools use these APIs legitimately"

    strings:
        $alloc  = "VirtualAllocEx" ascii
        $write  = "WriteProcessMemory" ascii
        $thread = "CreateRemoteThread" ascii

    condition:
        // 0x5A4D is "MZ", the magic number at the start of every Windows PE file.
        uint16(0) == 0x5A4D and all of them
}
