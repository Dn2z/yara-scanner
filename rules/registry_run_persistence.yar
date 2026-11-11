rule Registry_Run_Key_Reference : persistence
{
    meta:
        description = "References a Windows 'Run' registry key, a common way programs start at every login"
        severity = "low"
        note = "Installers and many legitimate apps do this too; treat as a lead, not a verdict"

    strings:
        // 'ascii wide' catches both plain strings and UTF-16 strings used inside Windows binaries.
        $run     = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $runonce = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase

    condition:
        any of them
}
