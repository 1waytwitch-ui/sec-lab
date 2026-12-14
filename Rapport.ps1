$area='Sauvegarde et reprise'
Probe 'Dernière création Windows Backup' {
 try{$evt=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Backup';Id=4} -MaxEvents 1 -ErrorAction Stop}
 catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){throw 'Aucun événement Backup 4'};if($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*'){throw 'Journal Backup absent'};throw}
 $p=$evt.Properties
 if($p.Count -lt 9 -or $null -eq $p[1].Value -or $p[1].Value -ne 0 -or $evt.TimeCreated -gt (Get-Date)){throw 'état'}
 $letters=@([regex]::Matches([string]$p[8].Value,'OriginalAccessPath="([A-Z]:)')|ForEach-Object {$_.Groups[1].Value}|Sort-Object -Unique)
 $others=@([IO.DriveInfo]::GetDrives()|Where-Object {$_.DriveType -eq 'Fixed' -and $_.Name.Substring(0,2) -notin $letters}|ForEach-Object {$_.Name.Substring(0,2)})
 "Succès journalisé le $($evt.TimeCreated.ToString('yyyy-MM-dd HH:mm')) · $([math]::Floor(((Get-Date)-$evt.TimeCreated).TotalDays)) j · cités $letters · non cités $others · intégrité et restauration non prouvées"
}
foreach($drive in [IO.DriveInfo]::GetDrives()){
 if($drive.DriveType -ne 'Fixed' -or !$drive.IsReady){continue}
 Probe "Image système · $($drive.Name)" {
  $base=Join-Path $drive.Name WindowsImageBackup
  Assert-Local $base
  if(!(Test-Path -LiteralPath $base -PathType Container)){'Aucun dossier visible';return}
  $count=0;$empty=0
  foreach($d in Get-ChildItem -LiteralPath $base -Force -Directory){
   Assert-Local $d.FullName
   foreach($b in Get-ChildItem -LiteralPath $d.FullName -Directory -Filter 'Backup *'){
    Assert-Local $b.FullName
    foreach($f in Get-ChildItem -LiteralPath $b.FullName -File -Filter '*.vhd*'){
     if($f.Extension -notin '.vhd','.vhdx'){continue}
     Assert-Local $f.FullName;$count++;if(!$f.Length){$empty++}
    }
   }
  }
  "$count conteneurs visibles dont $empty vides · contenu non validé"
 }
}
$area='Comptes et récupération'
$parent=[IO.FileInfo]::new($appFile)
$depth=0
while($parent){
 Probe "Distribution · ACL niveau $depth" {
  Assert-Local $parent.FullName
  $acl=Get-Acl -LiteralPath $parent.FullName
  $wide=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {
   $_.IdentityReference.Value -in 'S-1-1-0','S-1-5-11','S-1-5-32-545' -and $_.AccessControlType -eq 'Allow' -and !($_.PropagationFlags -band 2) -and ([int]$_.FileSystemRights -band 0x500D0156)
  })
  "ACL $(Fingerprint $acl.Sddl) · $($wide.Count) autorisations larges à examiner · écriture du compte courant $([LocalRights]::Writable($parent.FullName))"
 }
 $parent=if($depth -eq 0){$parent.Directory}else{$parent.Parent}
 $depth++
}
$area='Surveillance locale'
Probe 'Distribution · SHA-256' {Assert-Local $appFile;(Get-FileHash -LiteralPath $appFile).Hash}
Probe 'Authenticode · application' {
 $code=[Trust]::Offline($appFile)
 if($code -eq 0){'Chaîne acceptée hors ligne · révocation actuelle inconnue'}elseif($code -eq -2146762496){'Application non signée · comparer le SHA-256 hors bande'}else{throw 'état'}
}
Probe 'Journal Security · métadonnées' {(Get-WinEvent -ListLog Security).RecordCount}
Probe 'Démarrage · empreintes des exécutables' {
 'Périmètre direct, 64 Mio maximum'
 foreach($folder in 'CommonStartup','Startup'){
  $base=[Environment]::GetFolderPath($folder)
  if(!$base){continue}
  Assert-Local $base
  foreach($f in Get-ChildItem -LiteralPath $base -File -Filter '*.exe'){
   Assert-Local $f.FullName
   if($f.Length -le 64MB){"$(Fingerprint $f.Name) · $((Get-FileHash -LiteralPath $f.FullName).Hash)"}
  }
 }
}
$area='Logiciels et vulnérabilités'
Note 'Référentiels publics' @(Feed-Coverage)
foreach($group in $matchesLocal|Group-Object -Property {$_[13]}){
 Note "Bulletins · $($group.Name)" @($group.Group|ForEach-Object {"$($_[0]) · CVSS $($_[2]) · $($_[3]) · seuil $($_[5]) · $(Component-Id $_[13] $_[14]) · $($_[7])"})
}
foreach($k in $runtimeMap.Keys){Note $k $runtimeMap[$k]}
$ix=0
foreach($proof in $browserMap.Values|Sort-Object){$ix++;Note "Preuve éditeur $ix" $proof}
$inventory=@($sections[$area]['Inventaire · registre de désinstallation'])
if($states['Inventaire · registre de désinstallation'] -ne 'Mesuré'){$inventory=@();$covered=@{}}
if($rcBoard){
 $rcBoard.Collect()
 Note 'Visual C++ · DLL système, WinSxS et privées' ($rcBoard.Inventory())
}
if($inventory.Count){$index=Get-Index;Show-Coverage}
$sections[$area]['Inventaire · registre de désinstallation']=@(foreach($line in $inventory){
 $state=if($covered.ContainsKey($line)){'Partiellement évalué'}elseif($line -like '#*'){'Non évalué'}else{'Identifié sans règle vérifiée'}
 "$state · $line"
})

$rows=@(foreach($a in $sections.Keys){
 $mod=@{'Protection Windows'=1;'Réseau et persistance'=4;'Logiciels et vulnérabilités'=2;'Comptes et récupération'=6;'Sauvegarde et reprise'=8;'Surveillance locale'=3}[$a]
 foreach($k in $sections[$a].Keys){
  $m=if($k -like 'Inventaire*' -or $k -like 'Présence logicielle*'){5}elseif($k -in 'Services installés','Tâches planifiées'){3}else{$mod}
  $v=@($sections[$a][$k])
  $text=$v -join [Environment]::NewLine
  if($text.Length -gt 300000){$text=$text.Substring(0,300000)+' … tronqué'}
  [pscustomobject]@{Module=$m;Title=$k;Detail=$text;Level=4;State=[string]$states[$k];Hash=Fingerprint ($v -join '|')}
 }
})
[pscustomobject]@{Potential=$script:potentialCount;Measured=$measured;Unknown=$unknown;Covered=$covered.Count;Total=$inventory.Count;Rows=@($issues)+$rows;Stamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')}|ConvertTo-Json -Depth 6 -Compress
