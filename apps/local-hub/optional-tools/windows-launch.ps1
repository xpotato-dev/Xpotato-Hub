# Part of the local Hub distribution. Never use ExecutionPolicy Bypass or Unblock-File.
param([Parameter(Mandatory=$true)][ValidateSet('pscope','nbeat','wkeep','nbeat-capacity-preview')][string]$Tool,
      [Parameter(Mandatory=$true)][string]$ToolDirectory,[string]$Capacity,[string]$Scope)
$ErrorActionPreference='Stop'
function Test-Placement([string]$Path,[bool]$VolumeRoot) {
  $i=Get-Item -LiteralPath $Path -Force
  if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'placement'}
  $s=if([IO.Directory]::Exists($Path)){[IO.Directory]::GetAccessControl($Path)}else{[IO.File]::GetAccessControl($Path)}
  $d=[Security.AccessControl.RawSecurityDescriptor]::new($s.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access,Owner'))
  if($d.Owner.Value -notin $trusted -or $null -eq $d.DiscretionaryAcl){throw 'placement'}
  foreach($a in $d.DiscretionaryAcl){
    if(([int]$a.AceFlags -band 8) -ne 0){continue}
    if($a -isnot [Security.AccessControl.CommonAce] -or $a.IsCallback){throw 'placement'}
    if($a.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied){continue}
    if($a.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed){throw 'placement'}
    $mask=if($VolumeRoot){0x500c0040}else{0x500d0156}
    if($a.SecurityIdentifier.Value -notin $trusted -and ($a.AccessMask -band $mask)){throw 'placement'}
  }
}
try {
  $id=[Security.Principal.WindowsIdentity]::GetCurrent()
  if(([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 16}
  $trusted=@($id.User.Value,'S-1-5-18','S-1-5-32-544')
  $expected='0e49a8406eb604ada3efbb0b4116e1ca3d07ed1e95c5ca5a55d5c1d124573daa'
  $subdir='windows-x64'
  if($Tool -ceq 'nbeat-capacity-preview'){$Tool='nbeat';$subdir='windows-capacity-x64';$expected='9e77fd25d2ac5254001b68b66f7c463a173389330f05c5ff86bc2c93cbab9000'}
  $parent=Join-Path $PSScriptRoot $subdir
  $file=Join-Path $parent 'HubOptionalRead.exe'
  $profileRoot=[Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)+'\'
  if(!$parent.StartsWith($profileRoot,[StringComparison]::OrdinalIgnoreCase)){exit 11}
  $chain=@(); $p=[IO.DirectoryInfo]::new($parent)
  while($p){$chain=@($p.FullName)+$chain;$p=$p.Parent}
  $drive=[IO.DriveInfo]::new($chain[0])
  if($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS'){exit 11}
  foreach($item in $chain){Test-Placement $item ($item -eq $chain[0])}
  $entries=@([IO.Directory]::EnumerateFileSystemEntries($parent))
  if($entries.Count -ne 1 -or $entries[0] -cne $file){exit 11}
  Test-Placement $file $false
  $streams=@(Get-Item -LiteralPath $file -Stream * -Force)
  if($streams.Count -ne 1 -or $streams[0].Stream -ne ':$DATA'){exit 14}
  $hold=[IO.File]::Open($file,'Open','Read','Read')
  try {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$actual=[BitConverter]::ToString($sha.ComputeHash($hold)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
    if($actual -cne $expected){exit 12}
    if($Tool -eq 'nbeat'){$reply = & $file $Tool $ToolDirectory $Capacity $Scope}
    else {$reply = & $file $Tool $ToolDirectory}
    if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}; if(@($reply).Count -ne 1 -or $reply.Length -gt 8192){exit 15}; [Console]::Out.WriteLine($reply);exit 0
  }finally{$hold.Dispose()}
}catch{exit 11}
