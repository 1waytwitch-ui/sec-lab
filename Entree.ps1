param([string]$catalogDir,[string]$appFile,[bool]$refresh)
$ErrorActionPreference='Stop'
$WarningPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
[void][Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
$dir=$catalogDir
$sys=[Environment]::SystemDirectory
$sections=[ordered]@{};$attempts=@{};$watch=@{};$states=@{};$missing=@()
$measured=0;$unknown=0;$issues=@();$browserMap=@{};$runtimeMap=@{};$covered=@{}
$observed=@();$matchesLocal=@();$kevIds=@{}
function Risk($level,$title,$proof,$impact,$action,$cost,$before,$rollback){
 if($title -in $script:issues.Title){return}
 $script:issues+=[pscustomobject]@{Level=[int]$level;Title=$title;Detail="Preuve · $proof`nImpact · $impact`nAction · $action`nRisque · $cost`nPréalable · $before`nRetour · $rollback";Module=7}
}
Assert-Local $dir
if($refresh){Refresh-All;return}
try{
 $f=Last-File kev
 if($f){$kev=Read-Record $f.FullName;foreach($id in $kev.ids){if($id -cmatch '^CVE-\d{4}-\d{4,8}$'){$kevIds[$id]=$true}}}
}catch{$kevIds=@{}}























