# Contrôles de posture en compte standard, sans changement des composants.
$area='Protection Windows'
function Read-LocalEvents($log,$ids){
 try{Get-WinEvent -FilterHashtable @{LogName=$log;Id=$ids;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 300 -ErrorAction Stop}
 catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
}
Probe 'Windows Update · événements sur 30 jours' {
 $ev=@(Read-LocalEvents 'Microsoft-Windows-WindowsUpdateClient/Operational' @(19,20,25,31,34,41,43,44))
 "Journal visible · $($ev.Count) événements sélectionnés, maximum 300 · aucune recherche de mises à jour déclenchée"
 foreach($group in $ev|Group-Object Id){
  "ID $($group.Name) · $($group.Count) · dernier $($group.Group[0].TimeCreated.ToString('s'))"
 }
 foreach($entry in $ev|Where-Object Id -in 20,25,31|Select-Object -First 10){
  $code='code non exposé';$kb='KB non précisée'
  try{
   $xml=[xml]$entry.ToXml()
   foreach($field in $xml.Event.EventData.Data){
    $value=$field.InnerText
    if($field.Name -in 'errorCode','hr','hresult' -and $value -match '^(0x[a-f0-9]{1,8}|-?\d{1,10})$'){$code=$value}
    if($field.Name -in 'updateTitle','title' -and $value -match '\bKB\d{6,8}\b'){$kb=$Matches[0]}
   }
  }catch{}
  $phase=if($entry.Id -eq 20){'Échec installation'}elseif($entry.Id -eq 25){'Échec recherche'}else{'Échec téléchargement'}
  "$($entry.TimeCreated.ToString('s')) · $phase historique · $kb · $code · événement $($entry.RecordId) · résolution ultérieure à vérifier"
 }
}
Probe 'Maintenance Windows · redémarrage en attente' {
 $paths='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
 $signals=@($paths|Where-Object {Test-Path -LiteralPath $_ -ErrorAction Stop}).Count
 "$signals indicateurs présents sur deux · prérequis possibles, aucun redémarrage effectué"
}
Probe 'Maintenance Windows · échecs de correctifs à vérifier' {
 $events=@(foreach($eventCode in 19,20){
  try{Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=$eventCode and TimeCreated[timediff(@SystemTime) <= 2592000000]]]" -MaxEvents 300 -ErrorAction Stop}
  catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
 })
 $events=@($events|Sort-Object TimeCreated,RecordId -Descending)
 "Journal Système · 30 jours · maximum 300 succès et 300 échecs · $(@($events|Where-Object Id -eq 20).Count) échecs historiques, toutes mises à jour confondues"
 $known=@{}
 foreach($evt in $events){
  $data=([xml]$evt.ToXml()).Event.EventData
  $match=[regex]::Match([string]$data.InnerText,'\bKB[0-9]{6,8}\b')
  $code=($data.Data|Where-Object Name -eq 'errorCode'|Select-Object -First 1).InnerText
  if($code -notmatch '^(0x[a-f0-9]{8}|-?\d{1,10})$'){$code='non exposé'}
  if($evt.Id -eq 20){
   $tag=if($match.Success){$match.Value}else{'KB non précisée'}
   "$($evt.TimeCreated.ToString('s')) · $tag · échec installation · $code · événement $($evt.RecordId)"
  }elseif($match.Success){"$($evt.TimeCreated.ToString('s')) · $($match.Value) · installation réussie · événement $($evt.RecordId)"}
  if($match.Success -and !$known.ContainsKey($match.Value)){$known[$match.Value]=$evt.Id}
 }
 $pending=@($known.Keys|Where-Object {$known[$_] -eq 20}|Sort-Object)
 "$($known.Count) KB avec résultat lisible · $($pending.Count) derniers résultats en échec. Applicabilité et remplacement non déduits."
 foreach($kb in $pending){"$kb · présence actuelle à vérifier"}
}
Probe 'Intégrité · signatures hors ligne des composants Windows' {
 foreach($leaf in 'kernel32.dll','ntdll.dll','user32.dll','wintrust.dll','WindowsPowerShell\v1.0\powershell.exe'){
  $p=[IO.Path]::Combine([Environment]::SystemDirectory,$leaf)
  Assert-Local $p
  if(![IO.File]::Exists($p)){"$leaf · absent";continue}
  $trust=[Trust]::Offline($p)
  if($trust -eq 0){"$leaf · signature acceptée hors ligne"}else{"$leaf · non concluante ($trust), signature catalogue possible"}
 }
 'Pas de validation intégrale du magasin de composants ni de la révocation'
}
Probe 'Pilotes · inventaire des signatures PnP' {
 $drivers=@(Get-CimInstance Win32_PnPSignedDriver -Property IsSigned,DriverDate,DriverProviderName -OperationTimeoutSec 10)
 if(!$drivers.Count){throw 'vide'}
 $undetermined=@($drivers|Where-Object {$null -eq $_.IsSigned}).Count
 $unsigned=@($drivers|Where-Object {$_.IsSigned -eq $false}).Count
 $old=@($drivers|Where-Object {$_.DriverDate -is [datetime] -and $_.DriverDate -lt (Get-Date).AddYears(-5)}).Count
 "$($drivers.Count) entrées · $unsigned déclarées non signées · $undetermined inconnues · $old datées de plus de cinq ans. Une date seule ne prouve ni obsolescence ni vulnérabilité."
}
Probe 'Credential Guard · état déclaré par Windows' {
 if($dgErr){throw $dgErr}
 if($null -eq $dg.SecurityServicesRunning){throw 'état'}
 if(1 -in $dg.SecurityServicesRunning){'Exécution signalée'}else{'Exécution non signalée · vérifier édition et compatibilité'}
}
Probe 'Protection LSA · configuration déclarée' {
 $k=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
 $value=$k.GetValue('RunAsPPL',$null)
 if($null -eq $value){'Valeur non définie · protection effective inconnue'}
 else{"RunAsPPL $([int]$value) · exécution non déduite"}
}
Probe 'Defender · ASR et accès contrôlé aux dossiers' {
 try{
  $prefs=Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -Property AttackSurfaceReductionRules_Actions,EnableControlledFolderAccess -OperationTimeoutSec 6 -ErrorAction Stop
 }catch{
  if((Classify $_) -eq 'Accès refusé'){throw}
  $hresult=$_.Exception.HResult
  try{
   $prefs=Get-MpPreference -ErrorAction Stop|Select-Object AttackSurfaceReductionRules_Actions,EnableControlledFolderAccess
  }catch{
   if((Classify $_) -eq 'Accès refusé'){throw}
   throw ("ASR indisponible · CIM 0x{0:X8} · repli 0x{1:X8}" -f $hresult,$_.Exception.HResult)
  }
 }
 if($null -eq $prefs.EnableControlledFolderAccess){throw 'état'}
 "Accès contrôlé aux dossiers · code $($prefs.EnableControlledFolderAccess)"
 foreach($a in @($prefs.AttackSurfaceReductionRules_Actions)|Where-Object {$null -ne $_}|Group-Object){"ASR · code $($a.Name) · $($a.Count) règles déclarées"}
 'Absence de liste visible non concluante'
}
Probe 'Defender · compteurs des exclusions locales' {
 foreach($name in 'Paths','Extensions','Processes','IpAddresses'){
  $path="HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\$name"
  if(Test-Path -LiteralPath $path -ErrorAction Stop){
   "$name · $((Get-Item -LiteralPath $path).ValueCount) valeurs locales · application effective inconnue"
  }else{"$name · branche non visible"}
 }
}
Probe 'Intégrité du code · journal sur 30 jours' {
 $items=@(Read-LocalEvents 'Microsoft-Windows-CodeIntegrity/Operational' @(3033,3076,3077))
 "$($items.Count) événements sélectionnés, maximum 300. Une incompatibilité ou une politique peut expliquer ces événements."
 foreach($group in $items|Group-Object Id){"Événement $($group.Name) · $($group.Count)"}
}
$area='Réseau et persistance'
Probe 'Services · contexte de fonctionnement agrégé' {
 $set=@(Get-CimInstance Win32_Service -Property StartName,State,StartMode -OperationTimeoutSec 6)
 if(!$set.Count){throw 'vide'}
 $system=@($set|Where-Object {$_.StartName -in 'LocalSystem','NT AUTHORITY\SYSTEM' -and $_.State -eq 'Running'}).Count
 "$($set.Count) services · $system actifs sous le compte système. Fonctionnement privilégié à justifier par le rôle du poste."
}
Probe 'Tâches · privilèges déclarés' {
 $tasks=@(Get-ScheduledTask)
 if(!$tasks.Count){throw 'vide'}
 $active=@($tasks|Where-Object {$_.State -ne 'Disabled'})
 "$($active.Count) tâches non désactivées · $(@($active|Where-Object {$_.Principal.RunLevel -eq 'Highest'}).Count) avec niveau maximal demandé"
}
Probe 'Abonnements WMI permanents · compteurs' {
 foreach($type in '__EventFilter','__FilterToConsumerBinding'){
  $set=@(Get-CimInstance -Namespace root/subscription -ClassName $type -KeyOnly -OperationTimeoutSec 6)
  "$type · $($set.Count) entrées visibles · origine à vérifier en cas de variation"
 }
}
Probe 'Chargement des bibliothèques · stratégie déclarée' {
 $session=Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
 $mode=$session.GetValue('SafeDllSearchMode',$null)
 if($null -eq $mode){'Stratégie non définie explicitement · comportement effectif à vérifier'}else{"Stratégie explicite · valeur $([int]$mode)"}
}
Probe 'DNS · configuration agrégée' {
 $items=@(Get-DnsClientServerAddress -ErrorAction Stop)
 $values=@($items|ForEach-Object {$_.ServerAddresses}|Where-Object {$_}|Sort-Object -Unique)
 "$($values.Count) résolveurs déclarés · $(@($values|Where-Object {$_ -eq '::1' -or $_ -match '^127\.'}).Count) en boucle locale · vérifier les résolveurs attendus"
}
Probe 'Proxy · configuration utilisateur' {
 $proxy=Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
 "Indicateur manuel $($proxy.GetValue('ProxyEnable','non défini')) · configuration automatique déclarée $($proxy.GetValueNames() -contains 'AutoConfigURL') · aucune adresse lue"
}
Probe 'Hosts · nombre de déclarations actives' {
 $file=Join-Path $sys 'drivers\etc\hosts'
 Assert-Local $file
 if((Get-Item -LiteralPath $file).Length -gt 1MB){throw 'taille'}
 $count=0
 foreach($line in [IO.File]::ReadLines($file)){if($line -match '^\s*[^#\s]+\s+[^#\s]+'){$count++}}
 "$count lignes hors commentaires · ni adresse ni nom conservé"
}
Probe 'Partage SMB · état du serveur' {
 $config=Get-SmbServerConfiguration -ErrorAction Stop
 if($null -eq $config.EnableSMB1Protocol){throw 'état'}
 "SMB1 $($config.EnableSMB1Protocol) · SMB2/3 $($config.EnableSMB2Protocol) · signature requise $($config.RequireSecuritySignature) · accessibilité externe inconnue"
}
$area='Sauvegarde et reprise'
Probe 'Disques · compteurs de fiabilité visibles' {
 $drives=@(Get-PhysicalDisk -ErrorAction Stop)
 if(!$drives.Count){throw 'vide'}
 $observed=0
 foreach($drive in $drives){
  try{
   $health=Get-StorageReliabilityCounter -PhysicalDisk $drive -ErrorAction Stop
   if($null -ne $health.Wear -or $null -ne $health.Temperature){
    $observed++;"Disque $observed · température $($health.Temperature) · usure $($health.Wear) · erreurs de lecture non corrigées $($health.ReadErrorsUncorrected)"
   }
  }catch{}
 }
 if(!$observed){throw 'état'}
 "$observed / $($drives.Count) supports renseignés · aucune auto-évaluation SMART exhaustive"
}
$area='Surveillance locale'
Note 'Interpréter les écarts' @('Variation · différence entre deux relevés, potentiellement légitime','Configuration à vérifier · écart par rapport à une attente documentée','Vulnérabilité potentielle · plage compatible, conditions à corroborer','Indice de compromission · nécessite des preuves corrélées et une validation indépendante','Un accès distant autorisé ou une simple écoute réseau ne suffit pas à caractériser une menace.')
















