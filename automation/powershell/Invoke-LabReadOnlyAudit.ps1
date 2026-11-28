<#
.SYNOPSIS
    CyberRange Enterprise — Read-Only Windows & Active Directory Audit Collector (Phase 1 & 3)
.DESCRIPTION
    Collects read-only Windows Event Log heartbeats and synthetic AD group membership snapshots
    in lab.example.test without modifying host state. Never executes destructive actions.
#>
[CmdletBinding()]
param(
    [ValidateSet("Application", "System", "Security")]
    [string]$Channel = "Application",
    [int]$MaxEvents = 5
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Output "[CyberRange-ReadOnly-Audit] Querying channel '$Channel' (MaxEvents=$MaxEvents)..."
wevtutil.exe qe $Channel /c:$MaxEvents /rd:true /f:xml
