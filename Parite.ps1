$area='Comptes et récupération'
foreach($relative in '.ssh','.ssh\config','.ssh\authorized_keys','.gitconfig'){
 Probe "ACL utilisateur · $relative" {
  $p=Join-Path ([Environment]::GetFolderPath('UserProfile')) $relative
  Assert-Local $p
  if(!(Test-Path -LiteralPath $p)){'Absent du périmètre visible';return}
  $acl=Get-Acl -LiteralPath $p
  $wide=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {
   $_.IdentityReference.Value -in 'S-1-1-0','S-1-5-11','S-1-5-32-545' -and $_.AccessControlType -eq 'Allow' -and !($_.PropagationFlags -band 2) -and ([int]$_.FileSystemRights -band 0x500D0156)
  })
  "ACL $(Fingerprint $acl.Sddl) · $($wide.Count) droits larges à revoir · écriture courante $([LocalRights]::Writable($p))"
 }
}
$area='Protection Windows'
Probe 'Service Defender · activité du service uniquement' {(Get-Service WinDefend).Status.ToString()}
Probe 'TPM · périphériques énumérés, disponibilité inconnue' {
 $n=@(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SecurityDevices'" -Property DeviceID -OperationTimeoutSec 6|Where-Object DeviceID -match 'MSFT0101|PNP0C31').Count
 "$n périphériques TPM reconnus · initialisation non déduite"
}
Probe 'VBS · demande de configuration, exécution inconnue' {
 [int](Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' EnableVirtualizationBasedSecurity)
}
Probe 'CBS · paquets KB installés visibles, liste partielle' {
 foreach($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'){
  if($k.PSChildName -match '(?i)(KB\d{6,8})' -and $k.GetValue('CurrentState') -eq 112){$Matches[1]}
 }
}
$area='Surveillance locale'
Probe 'Defender · changements récents' {
 try{$list=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=(Get-Date).AddDays(-1);Id=5000,5001,5007,1116,1117,1118,1119,1002,2000,2001} -MaxEvents 300}
 catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){'Aucun événement correspondant sur 24 h';return};throw}
 $updates=@($list|Where-Object Id -eq 2000)
 if($list.Count -ge 300){'Lecture limitée aux 300 événements les plus récents'}
 foreach($e in $list){
  $category=switch($e.Id){
   5000 {'Protection temps réel activée à cet instant'}
   1002 {'Analyse interrompue'}
   1118 {'Erreur de traitement Defender'}
   1119 {'Erreur critique Defender'}
   2000 {'Mise à jour des renseignements de sécurité enregistrée'}
   2001 {'Échec de mise à jour signalé'}
   5007 {
    $near=@($updates|Where-Object {$_.RecordId -lt $e.RecordId -and $_.TimeCreated -le $e.TimeCreated -and ($e.TimeCreated-$_.TimeCreated).TotalSeconds -le 120})
    $isHash=$false
    try{$isHash=@($e.Properties|Where-Object {[string]$_.Value -match '\\CoreService\\WdConfigHash(\s|$)'}).Count -gt 0}catch{}
    if($isHash -and $near.Count){"WdConfigHash · mise à jour proche #$($near[0].RecordId) · origine plausible, à confirmer"}
    elseif($isHash){'WdConfigHash · origine inexpliquée, examiner le contexte'}
    else{'Changement de configuration · origine à vérifier'}
   }
   5001 {'Protection temps réel désactivée à cet instant · vérifier son état actuel'}
   1116 {'Détection déclarée · examiner localement'}
   1117 {'Action enregistrée · vérifier le résultat'}
  }
  "$($e.TimeCreated.ToString('s')) · ID $($e.Id) · enregistrement $($e.RecordId) · $category"
 }
}
Probe 'Lancements visibles · zones utilisateur' {
 $profile=[Environment]::GetFolderPath('UserProfile')+'\'
 foreach($proc in Get-Process){
  try{$p=$proc.Path;if($p -and $p.StartsWith($profile,[StringComparison]::OrdinalIgnoreCase)){Fingerprint $p}}catch{}
 }
}
Probe 'Exécutables voisins · empreinte et signature' {
 $base=Split-Path -Parent $appFile
 Assert-Local $base
 $all=@(Get-ChildItem -LiteralPath $base -File -Filter '*.exe'|Sort-Object Name)
 "$($all.Count) exécutables directs · 20 premiers, maximum 64 Mio chacun"
 foreach($file in $all|Select-Object -First 20){
  if($file.Length -gt 64MB -or ($file.Attributes -band 1024)){'Entrée hors limites';continue}
  try{
   $hash=(Get-FileHash -LiteralPath $file.FullName).Hash
   $status=[Trust]::Offline($file.FullName)
   "$(Fingerprint $file.Name) · $hash · résultat WinTrust local $status"
  }catch{'Entrée non vérifiée'}
 }
}
Probe 'Traces TeamViewer' {
 $n=0
 foreach($base in 'LocalApplicationData','ApplicationData','ProgramFiles','CommonApplicationData'){
  $p=Join-Path ([Environment]::GetFolderPath($base)) 'TeamViewer'
  Assert-Local $p
  if(Test-Path -LiteralPath $p -PathType Container){$n++;"$base · $(@(Get-ChildItem -LiteralPath $p -Force).Count) entrées directes"}
 }
 foreach($p in 'HKLM:\SOFTWARE\TeamViewer','HKCU:\SOFTWARE\TeamViewer','HKLM:\SOFTWARE\WOW6432Node\TeamViewer'){
  if(Test-Path -LiteralPath $p){$n++;$k=Get-Item -LiteralPath $p;"$p · $($k.ValueCount) valeurs directes"}
 }
 if(!$n){'Aucune trace aux emplacements examinés'}
}
$fixedRoots=@([IO.DriveInfo]::GetDrives()|Where-Object {$_.DriveType -eq 'Fixed' -and $_.IsReady}|ForEach-Object Name)
function Inspect-Entries($paths){
 $counts=@{present=0;unknown=0;missing=0}
 foreach($raw in $paths){
  $p=([string]$raw).Trim('"') -replace '^(?:\\SystemRoot|%SystemRoot%|%windir%)\\',"$env:SystemRoot\" -replace '^\\\?\?\\',''
  if($p -match '^system32\\'){$p="$env:SystemRoot\$p"}
  if($p -notmatch '^[A-Za-z]:\\[^"%~\r\n]+\.(exe|sys)$' -or $p.Substring(0,3) -notin $fixedRoots){$counts.unknown++;continue}
  try{Assert-Local $p;if([IO.File]::GetAttributes($p) -band 16){$counts.unknown++;continue};$counts.present++}
  catch [IO.FileNotFoundException],[IO.DirectoryNotFoundException]{$counts.missing++}
  catch{$counts.unknown++}
 }
 "Fichiers visibles $($counts.present) · absences à confirmer $($counts.missing) · indéterminés $($counts.unknown)"
}
foreach($class in 'Win32_Service','Win32_SystemDriver','Win32_StartupCommand'){
 Probe "Cibles · $class" {
  $prop=if($class -eq 'Win32_StartupCommand'){'Command'}else{'PathName'}
  $paths=foreach($item in Get-CimInstance -ClassName $class -Property $prop -OperationTimeoutSec 8){
   if([string]$item.$prop -match '^(?:"([^"]+\.(?:exe|sys))"|([^\s"]+\.(?:exe|sys)))(?:\s|$)'){"$($Matches[1])$($Matches[2])"}else{''}
  }
  if(!$paths){throw 'vide'}
  Inspect-Entries $paths
 }
}
Probe 'Cibles · tâches' {
 $paths=foreach($task in Get-ScheduledTask){foreach($a in $task.Actions){[string]$a.Execute}}
 if(!$paths){throw 'vide'}
 Inspect-Entries $paths
}























