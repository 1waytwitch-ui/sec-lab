function Assert-Local([string]$path){
 if($path -notmatch '^[A-Za-z]:\\' -or $path.Substring(3) -match '[:/*?]|(^|\\)\.{1,2}(\\|$)' -or [IO.Path]::GetFullPath($path) -ne $path){throw 'Chemin refusé'}
 $part=$path.Substring(0,3)
 foreach($segment in $path.Substring(3).Split('\')){
  $part=[IO.Path]::Combine($part,$segment)
  try{if([IO.File]::GetAttributes($part) -band 1024){throw 'Réanalyse refusée'}}
  catch [IO.FileNotFoundException],[IO.DirectoryNotFoundException]{return}
 }
}
function Classify($err){
 if($err.CategoryInfo.Category -eq 'PermissionDenied' -or $err.Exception.ToString() -match '80041003|80070005|UnauthorizedAccess|Accès refusé|Access is denied'){return 'Accès refusé'}
 if($err.Exception.Message -in 'Aucun événement Backup 4','Journal Backup absent','vide','état','masqué','non vérifié'){return 'Non vérifié'}
 'Erreur de collecte'
}
function Seal([byte[]]$bytes){
 [Security.Cryptography.ProtectedData]::Protect($bytes,[Text.Encoding]::UTF8.GetBytes('SEC LAB v2.2'),'CurrentUser')
}
function Unseal([byte[]]$bytes){
 [Security.Cryptography.ProtectedData]::Unprotect($bytes,[Text.Encoding]::UTF8.GetBytes('SEC LAB v2.2'),'CurrentUser')
}
function Fingerprint([string]$s){
 $h=[Security.Cryptography.SHA256]::Create()
 try{[BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace('-','').Substring(0,20)}finally{$h.Dispose()}
}
function Time-Id {Get-Date -Format 'yyyyMMdd-HHmmss-fff'}
function Get-NetClass([string]$remote){
 $ip=$null
 if(![Net.IPAddress]::TryParse($remote.Trim('[',']'),[ref]$ip)){return 'inconnue'}
 if($ip.IsIPv4MappedToIPv6){$ip=$ip.MapToIPv4()}
 if([Net.IPAddress]::IsLoopback($ip)){return 'boucle'}
 $b=$ip.GetAddressBytes()
 if($b.Length -eq 16){if($ip.IsIPv6LinkLocal -or ($b[0] -band 254) -eq 252){return 'locale'}}
 elseif($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -in 16..31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)){return 'locale'}
 'autre'
}
function Note($key,$value){
 if(!$sections.Contains($area)){$sections[$area]=[ordered]@{}}
 $sections[$area][$key]=@($value)
}
function Probe($key,[scriptblock]$read,[switch]$Stable){
 if($Sample -and ($key -match '^(Signatures|Exclusions|Santé physique|Volumes fixes|Empreintes|Fichiers présents|TPM|BitLocker|CBS |TCP établies|Service Defender|TPM ·|VBS ·)')){return}
 $attempts[$key]=Get-Date -Format "dd/MM/yyyy HH:mm:ss"; Write-Verbose $key
 try{
  $v=@(& $read | Sort-Object -Unique)
  if(!$v.Count -or $null -eq $v[0]){throw 'vide'}
  $states[$key]='Mesuré'
  if($key -eq 'Pare-feu par profil'){$states[$key]=if($v -match 'inactif'){'Non conforme'}else{'Conforme'}}
  if($v -contains 'Actif'){$states[$key]='Conforme'}
  if($v -contains 'Inactif' -or $v -contains 'Autorisation large détectée'){$states[$key]='Non conforme'}
  if($v -contains 'Absent du périmètre visible'){$states[$key]='Non applicable'}else{$script:measured++}
  Note $key $v
  if($Stable){$watch[$key]=@($v | ForEach-Object {Fingerprint $_})}
 }catch{$states[$key]=Classify $_;if($_.Exception.Message -match '^ASR indisponible · CIM 0x[A-F0-9]{8} · repli 0x[A-F0-9]{8}$'){$states[$key]="Non vérifié · "+$_.Exception.Message};if($_.Exception.Message -in 'Aucun événement Backup 4','Journal Backup absent'){$states[$key]='Non vérifié · '+$_.Exception.Message};if($_.Exception.Message -eq 'masqué'){$states[$key]='Non vérifié · valeurs masquées ou absentes'}; Note $key $states[$key];$script:unknown++;$script:missing+="$key · $($states[$key])"}
}
function Protection($label,$measureProtection){
 Probe $label {
  $v=& $measureProtection
  if($v -isnot [bool]){throw 'état'}
  if($v){'Actif'}else{
   Risk $(if($label -eq 'HVCI'){2}else{1}) $label 'Inactif' 'Réduction des protections' 'Étudier une activation validée' 'Incompatibilité ou interruption' 'Vérifier pilotes et moyens de secours' 'Restaurer le réglage précédent'
   'Inactif'
  }
 } -Stable
}
function Get-SupportLimit([string]$version){
 if($version -notmatch '^(6|7|8|9|10)\.0\.\d{1,4}$'){return}
 @{ '6'='2024-11-12';'7'='2024-05-14';'8'='2026-11-10';'9'='2026-11-10';'10'='2028-11-14'}[$Matches[1]]
}
function Get-Lifecycle {
 $results=@{}
 foreach($folder in 'Microsoft.NETCore.App','Microsoft.WindowsDesktop.App','Microsoft.AspNetCore.App'){
  $base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) "dotnet\shared\$folder"
  Assert-Local $base
  if(!(Test-Path -LiteralPath $base)){continue}
  foreach($d in Get-ChildItem -LiteralPath $base -Directory){
   $limit=Get-SupportLimit $d.Name
   if(!$limit){continue}
   $dll=@{'Microsoft.NETCore.App'='System.Private.CoreLib.dll';'Microsoft.WindowsDesktop.App'='PresentationFramework.dll';'Microsoft.AspNetCore.App'='Microsoft.AspNetCore.dll'}[$folder]
   $p=Join-Path $d.FullName $dll
   Assert-Local $p
   if(!(Test-Path -LiteralPath $p) -or ((Get-Item -LiteralPath $p).VersionInfo.ProductVersion -split '[+-]')[0] -cne $d.Name){continue}
   $results["$folder $($d.Name)"]=$limit
  }
 }
 foreach($key in $results.Keys|Sort-Object){
  $limit=$results[$key]
  $expired=(Get-Date).Date -gt [datetime]::ParseExact($limit,'yyyy-MM-dd',[cultureinfo]::InvariantCulture)
  [pscustomobject]@{name=$key;expired=$expired;limit=$limit}
 }
}
function Get-AccountReview {
 $admins=@(Get-LocalGroupMember -SID S-1-5-32-544|ForEach-Object {$_.SID.Value})
 foreach($u in Get-LocalUser|Where-Object {$_.Enabled -and $_.PasswordRequired -eq $false}){
  $role=if($u.SID.Value -in $admins){'administrateur direct'}else{'hors administrateurs directs'}
  "$($u.PrincipalSource) · $role · obligation absente · état réel inconnu"
 }
}
function Get-ResidualSummary {
 foreach($name in 'TeamViewer','AnyDesk','RustDesk'){
  $count=0
  foreach($base in 'LocalApplicationData','ApplicationData','ProgramFiles','CommonApplicationData'){
   $path=Join-Path ([Environment]::GetFolderPath($base)) $name
   Assert-Local $path
   if(Test-Path -LiteralPath $path -PathType Container){$count++}
  }
  $keys=0
  foreach($base in 'HKCU:\Software','HKLM:\Software','HKLM:\Software\WOW6432Node'){
   if(Test-Path -LiteralPath "$base\$name"){$keys++}
  }
  if($count -or $keys){
   $active=@(Get-Process "$name*").Count
   $services=@(Get-Service "$name*").Count
   "$name · $count dossiers, $keys branches, $active processus, $services services · vérifier installation et propriétaire, exclure historiques et sessions, sauvegarder et vérifier avant accord"
  }
 }
}

























