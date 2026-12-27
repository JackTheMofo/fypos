<#
.SYNOPSIS
    Verifies owner SID, protected root ACL, child inheritance, and absence of reparse points
    on C:\ProgramData\FYPOS (or a specified test directory).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\verify_fypos_acls.ps1
    powershell -ExecutionPolicy Bypass -File scripts\verify_fypos_acls.ps1 -TargetDir C:\Temp\fypos-acl-test
#>
param(
    [string]$TargetDir = "C:\ProgramData\FYPOS"
)

$ErrorActionPreference = "Stop"

$SidSystem = "S-1-5-18"
$SidAdmins = "S-1-5-32-544"
$SidUsers  = "S-1-5-32-545"
$SidCreatorOwner = "S-1-3-0"

$Failures = New-Object System.Collections.Generic.List[string]

function Add-Failure([string]$Msg) {
    Write-Host "[FAIL] $Msg" -ForegroundColor Red
    $Failures.Add($Msg)
}

function Get-SidString($IdentityRef) {
    try {
        return $IdentityRef.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $IdentityRef.Value
    }
}

function Test-ReparsePoint([string]$Path) {
    $attrs = [System.IO.File]::GetAttributes($Path)
    return ($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
}

if (-not (Test-Path -LiteralPath $TargetDir)) {
    throw "Target directory does not exist: $TargetDir"
}

if (Test-ReparsePoint $TargetDir) {
    Add-Failure "Root directory is a symlink/junction/reparse point: $TargetDir"
    exit 1
}

$rootAcl = Get-Acl -LiteralPath $TargetDir
$rootOwner = Get-SidString $rootAcl.Owner
if ($rootOwner -ne $SidAdmins) {
    Add-Failure "Root owner is $rootOwner (expected $SidAdmins Administrators): $TargetDir"
} else {
    Write-Host "[PASS] Root owner is Administrators ($SidAdmins)"
}

if (-not $rootAcl.AreAccessRulesProtected) {
    Add-Failure "Root ACL still inherits parent permissions (AreAccessRulesProtected=false): $TargetDir"
} else {
    Write-Host "[PASS] Root ACL inheritance is disabled (protected)"
}

$seenSystem = $false
$seenAdmins = $false
$seenUsers  = $false

foreach ($rule in $rootAcl.Access) {
    $sid = Get-SidString $rule.IdentityReference
    if ($sid -eq $SidCreatorOwner) {
        Add-Failure "Root ACL contains CREATOR OWNER ($SidCreatorOwner)"
    } elseif ($rule.AccessControlType -ne "Allow") {
        Add-Failure "Unexpected Deny rule on root for ${sid}: $($rule.FileSystemRights)"
    } elseif ($sid -eq $SidSystem) {
        if ($rule.FileSystemRights -eq "FullControl") { $seenSystem = $true }
        else { Add-Failure "SYSTEM on root has $($rule.FileSystemRights) (expected FullControl)" }
    } elseif ($sid -eq $SidAdmins) {
        if ($rule.FileSystemRights -eq "FullControl") { $seenAdmins = $true }
        else { Add-Failure "Administrators on root has $($rule.FileSystemRights) (expected FullControl)" }
    } elseif ($sid -eq $SidUsers) {
        $allowedRx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        $sync      = [System.Security.AccessControl.FileSystemRights]::Synchronize
        $mask      = $rule.FileSystemRights -band (-bnot ($allowedRx -bor $sync))
        if ($mask -eq 0) {
            $seenUsers = $true
        } else {
            Add-Failure "Users on root has extra rights beyond ReadAndExecute: $($rule.FileSystemRights)"
        }
    } else {
        Add-Failure "Unexpected ACE on root for ${sid}: $($rule.FileSystemRights)"
    }
}

if (-not $seenSystem) { Add-Failure "Missing SYSTEM FullControl rule on root" }
if (-not $seenAdmins) { Add-Failure "Missing Administrators FullControl rule on root" }
if (-not $seenUsers)  { Add-Failure "Missing Users ReadAndExecute rule on root" }

function Check-Children([string]$ParentDir) {
    $items = Get-ChildItem -LiteralPath $ParentDir -Force -ErrorAction Stop
    foreach ($item in $items) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Add-Failure "Reparse point/junction found inside data dir: $($item.FullName)"
            continue
        }
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = Get-SidString $acl.Owner
        if ($owner -ne $SidAdmins) {
            Add-Failure "Owner is $owner (expected $SidAdmins): $($item.FullName)"
        }
        if ($acl.AreAccessRulesProtected) {
            Add-Failure "Child has protected ACL instead of inheriting parent: $($item.FullName)"
        }
        foreach ($rule in $acl.Access) {
            $sid = Get-SidString $rule.IdentityReference
            if (-not $rule.IsInherited) {
                Add-Failure "Explicit (non-inherited) ACE on child for ${sid}: $($item.FullName) [$($rule.FileSystemRights)]"
            }
            if (-not $item.PSIsContainer -and ($rule.InheritanceFlags -ne "None")) {
                Add-Failure "File has container/object inheritance flags ($($rule.InheritanceFlags)): $($item.FullName)"
            }
            if ($sid -eq $SidUsers) {
                $allowedRx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
                $sync      = [System.Security.AccessControl.FileSystemRights]::Synchronize
                $mask      = $rule.FileSystemRights -band (-bnot ($allowedRx -bor $sync))
                if ($mask -ne 0) {
                    Add-Failure "Users has extra rights ($($rule.FileSystemRights)) on $($item.FullName)"
                }
            }
        }
        if ($item.PSIsContainer) {
            Check-Children $item.FullName
        }
    }
}

Check-Children $TargetDir

if ($Failures.Count -gt 0) {
    Write-Host "`nACL verification FAILED with $($Failures.Count) issue(s)." -ForegroundColor Red
    exit 1
}

Write-Host "`n[PASS] Owner, root ACL, child inheritance, and reparse checks all passed for $TargetDir." -ForegroundColor Green
exit 0
