$area='Protection Windows'
try{$mp=Get-MpComputerStatus}catch{$mpErr=$_}
Protection Defender {if($mpErr){throw $mpErr};$mp.AntivirusEnabled}
Protection 'Temps réel' {if($mpErr){throw $mpErr};$mp.RealTimeProtectionEnabled}
Protection 'Antifalsification' {if($mpErr){throw $mpErr};$mp.IsTamperProtected}
Probe 'Exclusions visibles' {throw 'masqué'} -Stable
Protection 'Secure Boot (registre)' {1 -eq (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' UEFISecureBootEnabled)}
Probe 'TPM' {
 $t=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -Property IsEnabled_InitialValue,IsActivated_InitialValue -OperationTimeoutSec 6
 if($null -eq $t.IsEnabled_InitialValue -or $null -eq $t.IsActivated_InitialValue){throw 'état'}
 "Activé=$($t.IsEnabled_InitialValue) · disponible=$($t.IsActivated_InitialValue) · préparation complète non vérifiée"
} -Stable
try{$dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard}catch{$dgErr=$_}
Protection VBS {if($dgErr){throw $dgErr};if($null -ne $dg.VirtualizationBasedSecurityStatus){$dg.VirtualizationBasedSecurityStatus -eq 2}}
Protection HVCI {if($dgErr){throw $dgErr};if($null -ne $dg.SecurityServicesRunning){2 -in $dg.SecurityServicesRunning}}
Protection 'Pile noyau' {if($dgErr){throw $dgErr};if($null -ne $dg.SecurityServicesRunning){5 -in $dg.SecurityServicesRunning}}
Probe 'BitLocker' {
 Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Property DriveLetter,ProtectionStatus,ConversionStatus -OperationTimeoutSec 6 | ForEach-Object {
  if($_.DriveLetter -match '^[A-Z]:$' -and $null -ne $_.ProtectionStatus -and $null -ne $_.ConversionStatus){"$($_.DriveLetter) · conversion $([int]$_.ConversionStatus) · protection $([int]$_.ProtectionStatus)"}
 }
} -Stable
Probe 'Build Windows' {
 $os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
 $build="$($os.CurrentBuildNumber).$($os.UBR)"
 $build
 if($os.CurrentBuildNumber -in '26100','26200','26300' -and $os.InstallationType -eq 'Client'){
  Note 'Windows Update · repères du 11 décembre 2026' @("Installé $build","Minimum de sécurité $($os.CurrentBuildNumber).10248 · KB5135566","Dernier build documenté dans cette base $($os.CurrentBuildNumber).10253 · KB5143899 · vérifier applicabilité et remplacements. Un écart ne prouve pas une tentative échouée.")
 }
 if($os.CurrentBuildNumber -in '26100','26200','26300' -and $os.InstallationType -eq 'Client' -and $null -ne $os.UBR -and [int]$os.UBR -lt 10248 -and (Get-Date) -ge [datetime]'2026-12-08'){
  Risk 1 'Windows · cumulatif de sécurité de décembre 2026 à vérifier' "Build $build inférieur au seuil $($os.CurrentBuildNumber).10248 · KB5135566 du 8 décembre 2026" 'Correctifs de cette cumulative non attestés par le build' 'Consulter le diagnostic et vérifier les mises à jour de remplacement' 'Redémarrage et compatibilité à prévoir' 'Vérifier la sauvegarde et le moyen de récupération' 'Plan de retour à valider avant intervention'
 }
} -Stable
Probe 'Correctifs QFE visibles' {Get-HotFix | ForEach-Object {if($_.HotFixID -match '^KB\d+$'){$_.HotFixID}}} -Stable
Note 'Windows Update' 'Seuil historique Windows 11 de décembre 2026. Un build supérieur ne prouve pas une actualisation complète. Aucune recherche en ligne.'
Note 'Chiffrement · contexte' 'Un volume volontairement non chiffré reste exposé en cas de perte physique. Une collecte BitLocker refusée ne permet pas de déduire son état. Aucun changement automatique.'
$area='Réseau et persistance'
Probe 'Pare-feu par profil' {
 $fw=New-Object -ComObject HNetCfg.FwPolicy2
 foreach($i in 1,2,4){
  $label=@{1='Domaine';2='Privé';4='Public'}[$i]
  if($fw.FirewallEnabled($i)){"$label actif"}else{
   "$label inactif"
   Risk 0 "Pare-feu $label" 'Profil désactivé' 'Flux entrants possibles' 'Revoir la politique du profil' 'Coupure réseau' 'Accès console et copie des règles' 'Restaurer la politique précédente'
  }
 }
} -Stable
Probe 'Règles pare-feu' {
 $fw=New-Object -ComObject HNetCfg.FwPolicy2
 foreach($r in $fw.Rules){
  $hash=Fingerprint (@($r.Name,$r.Enabled,$r.Direction,$r.Action,$r.Profiles,$r.Protocol,$r.LocalPorts,$r.RemotePorts,$r.RemoteAddresses,$r.LocalAddresses,$r.ApplicationName,$r.ServiceName) -join '|')
  "$hash · active=$($r.Enabled) · sens=$($r.Direction) · action=$($r.Action)"
 }
} -Stable
function Alias-Name($s){
 if(!$s){return 'inconnu'}
 if($s -match '^(system|svchost|sshd|ssh|tailscaled?|TeamViewer(_Service)?|AnyDesk|RustDesk|node|python|Code|TermService|WinDefend|MpsSvc|wuauserv|explorer|msedge|chrome|brave|powershell|spoolsv|postgres|mysqld)$'){return $s}
 '#'+(Fingerprint $s)
}
Probe 'Services installés' {Get-Service | ForEach-Object {"$(Alias-Name $_.Name) · $($_.StartType) · $($_.Status)"}} -Stable
Probe 'Accès distant · services connus' {
 Get-Service | Where-Object Name -Match '^(sshd|tailscale|teamviewer|anydesk|rustdesk|termservice)$' | ForEach-Object {"$($_.Name) · $($_.Status)"}
} -Stable
Probe 'Tâches planifiées' {Get-ScheduledTask | ForEach-Object {(Fingerprint ($_.TaskPath+$_.TaskName+'|'+$_.Date+'|'+($_.Triggers.StartBoundary -join ',')+'|'+($_.Actions.Execute -join ',')))+' · actif='+($_.State -ne 'Disabled')}} -Stable
try{
 $processes=@{}
 Get-Process | ForEach-Object {$processes["$($_.Id)"]=Alias-Name $_.ProcessName}
 $tcp=Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'State=2 OR State=5' -Property LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess -OperationTimeoutSec 6
 $listeners=[Collections.Generic.List[string]]::new()
 $active=[Collections.Generic.List[string]]::new()
 $zones=[Collections.Generic.List[string]]::new()
 $zones.Add('Groupes TCP · instantané CIM IPv4 et IPv6')
 foreach($socket in $tcp){
  $app=$processes[[string]$socket.OwningProcess]
  if(!$app){$app='inconnu'}
  if([int]$socket.State -eq 2){
   $scope=if($socket.LocalAddress -match '^127\.|^::1$'){'local'}elseif($socket.LocalAddress -in '0.0.0.0','::'){'toutes interfaces'}else{'interface spécifique'}
   $listeners.Add("$($socket.LocalPort) · $scope · $app")
  }elseif([int]$socket.State -eq 5){
   $active.Add($app)
   $zone=Get-NetClass $socket.RemoteAddress
   if($zone -ne 'boucle'){
    $service=if($socket.RemotePort -ge 49152){'dynamique'}else{[string]$socket.RemotePort}
    $zones.Add("$app · $zone · $service")
   }
  }
 }
 if(!$listeners.Count){$listeners.Add('Aucune écoute visible dans cet instantané')}
 if(!$active.Count){$active.Add('Aucune connexion établie visible')}
}catch{$listeners=$active=$zones=$null}
Probe 'Profils TCP · catégories et ports distants' {$zones} -Stable
Probe 'Écoutes TCP' {$listeners} -Stable
Probe 'TCP établies par processus' {$active | Group-Object | ForEach-Object {"$($_.Name) × $($_.Count)"}}
Note 'Portée' 'Écoute ≠ accessibilité externe. Aucun test distant. Règles Windows, sens 1 entrant, 2 sortant, action 1 autoriser, 0 bloquer.'


$area='Logiciels et vulnérabilités'
Probe 'Inventaire · registre de désinstallation' {
 foreach($base in 'HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node','HKCU:\SOFTWARE'){
  $u="$base\Microsoft\Windows\CurrentVersion\Uninstall"
  if(!(Test-Path $u)){continue}
  foreach($entry in Get-ChildItem -LiteralPath $u){
   $n=$entry.GetValue('DisplayName',$null,'DoNotExpandEnvironmentNames')
   if(!$n){continue}
   $record=$null; if(!$Sample -and $n -match '^Microsoft (\.NET Runtime|Windows Desktop Runtime) - '){
    $record=Get-RuntimeRecord $n ($entry.GetValue('Publisher',$null,'DoNotExpandEnvironmentNames')) $base
    
   }
   $v=[string]$entry.GetValue('DisplayVersion',$null,'DoNotExpandEnvironmentNames')
   if($v -notmatch '^\d{1,5}(\.\d{1,6}){0,4}(\.windows\.\d)?$'){$v='?'}
   if($n -match '^(Git|Node\.js|Python|Microsoft Visual Studio Code|TeamViewer( Host| Full Client)?|Tailscale|AnyDesk|RustDesk|Malwarebytes|7-Zip|Microsoft Edge|Brave|Google Chrome|OpenSSH|VLC media player)( |$)'){
    $product=$Matches[1]
    $publisher=$entry.GetValue('Publisher',$null,'DoNotExpandEnvironmentNames')
    if(!$Sample -and $n -cin 'Google Chrome','Microsoft Edge' -and !$browserMap.ContainsKey($n)){
     $proof=Get-BrowserPatch $n $v $publisher $base
     if($proof){$script:browserMap[$n]=$proof;$script:covered["$product · $v · $(Fingerprint $n)"]=$true}
    }
    if(!$Sample -and $n -match '^(Microsoft Visual Studio Code \(User\)|Python 3\.12\.\d+ \(64-bit\))$'){
     $proof=Get-DevPatch $n $v $publisher $base
     if($proof -and !$browserMap.ContainsKey($proof)){$script:browserMap[$proof]=$proof;$script:covered["$product · $v · $(Fingerprint $n)"]=$true}
    }
    if($n -ceq 'Tailscale'){
     $patch=Get-RemotePatch $n $v $publisher $base
     if($patch){$script:browserMap['Tailscale']=$patch;$script:covered["$product · $v · $(Fingerprint $n)"]=$true}
    }
    $canonical=if($n -match '^7-Zip \d+\.\d+ \(x64\)$'){'7-Zip'}elseif($n -in 'TeamViewer','TeamViewer Host','TeamViewer Full Client'){'TeamViewer'}elseif($n -in 'Node.js','Git'){$product}
    if($canonical){
     $valid=($canonical -eq '7-Zip' -and $publisher -eq 'Igor Pavlov') -or ($canonical -eq 'Node.js' -and $publisher -in 'Node.js Foundation','OpenJS Foundation') -or ($canonical -eq 'Git' -and $publisher -eq 'The Git Development Community') -or ($canonical -eq 'TeamViewer' -and $n -ne 'TeamViewer' -and $publisher -match '^TeamViewer (Germany )?GmbH$')
     $script:observed+=[pscustomobject]@{name=$canonical;line="$product · $v · $(Fingerprint $n)";version=$v;validPublisher=$valid;trusted=$valid -and $base -ne 'HKCU:\SOFTWARE'}
    }
    $line="$product · $v · "+(Fingerprint $n)
    Add-Software $n $v $publisher $line (Get-Channel $entry)
    $line
   }else{
    $line="#$(Fingerprint $n) · $v"
    Add-Software $n $v ($entry.GetValue('Publisher',$null,'DoNotExpandEnvironmentNames')) $line (Get-Channel $entry)
    if($record -and !$runtimeMap.ContainsKey($record.package)){
     $script:runtimeMap[$record.package]=$record.message
     if($record.verified){$script:covered[$line]=$true}
    }
    $line
   }
  }
 }
} -Stable
if(!$Sample -and $states['Inventaire · registre de désinstallation'] -eq 'Mesuré'){Analyze-Inventory}
if(!$Sample){
 Probe 'AppX et MSIX · métadonnées signées déclarées' {Get-AppPackageSummary}
 Probe 'Cycle de support .NET x64' {
  $all=@(Get-Lifecycle)
  if(!$all.Count){'Absent du périmètre visible'}
  foreach($e in $all){
   "$($e.name) · fin $($e.limit) · https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core"
   if($e.expired){Risk 1 "Fin de support · $($e.name)" "Échéance $($e.limit) · version DLL corroborée" 'Maintenance terminée' 'Inventorier les dépendants puis tester une branche prise en charge' 'Incompatibilité' 'Copie de test isolée' 'Conserver le runtime initial pendant la recette'}
  }
 } -Stable
 Probe 'Présence logicielle · revue sans suppression' {Get-ResidualSummary} -Stable
 $review=@()
 try{$review=@(Get-AccountReview);Note 'Sans obligation · comptes actifs' (@("Total $($review.Count)")+$review)}catch{Note 'Sans obligation · comptes actifs' 'Indéterminé'}
}
$area='Comptes et récupération'
Probe 'Comptes locaux' {Get-LocalUser | ForEach-Object {"$(Fingerprint $_.SID.Value) · actif=$($_.Enabled) · mot de passe requis=$($_.PasswordRequired)"}} -Stable
Probe 'Profil · consentement Windows' {
 $k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
 $lua=Get-ItemPropertyValue $k EnableLUA
 $desktop=Get-ItemPropertyValue $k PromptOnSecureDesktop
 $prompt=Get-ItemPropertyValue $k ConsentPromptBehaviorAdmin
 if($lua -notin 0,1 -or $desktop -notin 0,1 -or $prompt -notin (0..5)){throw 'format'}
 "UAC $lua · bureau sécurisé $desktop · consentement administrateur $prompt"
 if(!$lua -or !$desktop -or !$prompt){'Révision nécessaire'}
} -Stable
if($sections[$area]['Profil · consentement Windows'] -contains 'Révision nécessaire'){
 Risk 1 'Consentement UAC à revoir' 'Paramètre de consentement ou bureau sécurisé désactivé' 'Élévation moins contrôlée' 'Faire examiner la stratégie effective avant toute élévation' 'Blocage des outils habituels' 'Accès de secours et stratégie sauvegardée' 'Rétablir uniquement les paramètres documentés'
}
Probe 'Profil · comptes locaux actifs' {
 $users=@(Get-LocalUser | Where-Object Enabled)
 "$($users.Count) actifs · $(@($users|Where-Object {-not $_.PasswordRequired}).Count) sans obligation de mot de passe selon le compte · mot de passe réel inconnu"
 if($users.SID.Value -match '-501$'){'Invité intégré actif · vérifier la justification'}
} -Stable
Probe 'Profil · authentification RDP' {
 $key='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
 $block=Get-ItemPropertyValue $key fDenyTSConnections
 $nla=Get-ItemPropertyValue "$key\WinStations\RDP-Tcp" UserAuthentication
 "Refus local $block · authentification réseau $nla · exposition effective inconnue"
 if($block -eq 0 -and $nla -eq 0){'Authentification préalable à revoir'}
} -Stable
Probe 'Profil · stratégies navigateur' {
 foreach($vendor in 'Microsoft\Edge','Google\Chrome','BraveSoftware\Brave'){
  $key="HKLM:\SOFTWARE\Policies\$vendor"
  $status='non définie au niveau machine'
  if(Test-Path -LiteralPath $key){
   $value=(Get-Item -LiteralPath $key).GetValue('PasswordManagerEnabled',$null)
   if($null -ne $value){$status="code $([int]$value)"}
  }
  "$vendor · stratégie gestionnaire de mots de passe $status · réglage effectif inconnu"
 }
} -Stable
Probe 'Administrateurs directs' {
 Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object {if($_.SID.Value -match '-500$'){'Administrateur intégré'}else{Fingerprint $_.SID.Value}}
} -Stable
Note 'Checklist manuelle · ne rien saisir' @('□ Accès local de secours disponible','□ Second facteur indépendant utilisable','□ Codes de récupération conservés hors ligne','□ Tester la récupération sans fermer les sessions critiques')
$area='Sauvegarde et reprise'
Probe 'WinRE · configuration locale' {
 $p="$([Environment]::SystemDirectory)\Recovery\ReAgent.xml"
 Assert-Local $p
 if((Get-Item -LiteralPath $p -Force).Length -gt 262144){throw 'taille'}
 $cfg=[Xml.XmlReaderSettings]::new()
 $cfg.DtdProcessing='Prohibit';$cfg.XmlResolver=$null;$cfg.MaxCharactersInDocument=262144
 $reader=[Xml.XmlReader]::Create($p,$cfg)
 try{
  if(!$reader.ReadToFollowing('InstallState')){throw 'format'}
  switch($reader.GetAttribute('state')){
   '1' {'InstallState 1 · démarrage de secours non testé'}
   '0' {'InstallState 0 · vérifier la disponibilité avant intervention'}
   default {throw 'inconnu'}
  }
 }finally{$reader.Dispose()}
} -Stable
Probe 'Volumes fixes' {foreach($d in [IO.DriveInfo]::GetDrives()){if($d.DriveType -eq 'Fixed' -and $d.IsReady){"$($d.Name) · $([math]::Round($d.AvailableFreeSpace/1GB,1)) Gio libres sur $([math]::Round($d.TotalSize/1GB))"}}}
Probe 'Santé physique' {Get-PhysicalDisk | ForEach-Object {"Disque $([int]$_.DeviceId) · $($_.HealthStatus)"}} -Stable
$area='Surveillance locale'
Probe 'Démarrage · entrées déclarées' {
 'Inventaire'
 foreach($h in 'HKLM:\SOFTWARE','HKCU:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node'){
  foreach($tail in 'Run','RunOnce'){
   $path="$h\Microsoft\Windows\CurrentVersion\$tail"
   if(Test-Path -LiteralPath $path){foreach($n in (Get-Item -LiteralPath $path).GetValueNames()){Fingerprint "$path|$n"}}
  }
 }
 foreach($folder in 'CommonStartup','Startup'){
  $p=[Environment]::GetFolderPath($folder)
  if($p){Assert-Local $p;foreach($f in Get-ChildItem -LiteralPath $p -Force -File){Fingerprint "$folder|$($f.Name)|$($f.LastWriteTimeUtc.Ticks)|$($f.Length)"}}
 }
} -Stable
Probe 'Groupes locaux' {Get-LocalGroup | ForEach-Object {Fingerprint "$($_.SID.Value)|$($_.Name)"}} -Stable
Probe 'SSH · métadonnées config et authorized_keys' {
 'Métadonnées uniquement'
 foreach($n in 'config','authorized_keys'){
  $p="$env:USERPROFILE\.ssh\$n"
  Assert-Local $p
  if(Test-Path -LiteralPath $p){$f=Get-Item -LiteralPath $p;"$n · $($f.Length) octets · $($f.LastWriteTimeUtc.ToString('s')) UTC"}
 }
} -Stable
Probe 'Pilotes système · métadonnées' {
 $folder="$sys\drivers"
 Assert-Local $folder
 foreach($driver in Get-ChildItem -LiteralPath $folder -Filter *.sys -File){
  "$(Fingerprint $driver.Name) · $($driver.Length) · $($driver.LastWriteTimeUtc.Ticks)"
 }
} -Stable





























