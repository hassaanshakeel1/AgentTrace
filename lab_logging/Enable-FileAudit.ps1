<#
.SYNOPSIS
    Step 2, on the victim VM, AFTER every start of DVAA: Windows records who reads, writes or deletes the files of the sandbox (4663).
.DESCRIPTION
    The file tools of DVAA 0.9.2 really read and write files of the sandbox folder (src/index.js, fs.readFileSync and fs.writeFileSync),
    so event 4663 can show them. "execute" is simulated: only cat, ls, env and find read real sandbox files, and no process starts.
    DVAA creates a new sandbox at every start, so this script must run again after a restart of DVAA.
.PARAMETER Secret
    More files or folders to watch, for example planted secret files outside of the sandbox.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\lab_logging\Enable-FileAudit.ps1 -Secret C:\lab\secrets
#>
[CmdletBinding()]
param([string[]]$Secret = @())
. "$PSScriptRoot\LabCommon.ps1"
Assert-LabVm

Invoke-Tool 'auditpol.exe' @('/set', "/subcategory:$($Audit['File System (4663)'])", '/success:enable', '/failure:enable') | Out-Null
$sandbox = @(Get-Sandbox)
if (-not $sandbox) { throw 'No sandbox of a running DVAA was found. Start DVAA first.' }

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$rights = [Security.AccessControl.FileSystemRights]'ReadData, WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
foreach ($path in @($sandbox.FullName) + $Secret) {
    $item = Get-Item -LiteralPath $path -Force
    $inherit = if ($item.PSIsContainer) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    $rule = New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, $inherit, 'None', 'Success, Failure')
    $acl = Get-Acl -LiteralPath $path -Audit
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $path -AclObject $acl
    Write-Host "Watched: $path" -ForegroundColor Green
}
