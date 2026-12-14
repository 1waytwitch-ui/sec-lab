$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
. ([scriptblock]::Create((Get-Content Aliases.ps1 -Raw -Encoding UTF8)))
. ([scriptblock]::Create((Get-Content Correlation.ps1 -Raw -Encoding UTF8)))
$m=@{criteria='cpe:2.3:a:google:chrome:*:*:*:*:*:windows:x64:*';vulnerable=$true;versionStartIncluding='1.0';versionEndExcluding='2.0'}
$n=@{operator='OR';cpeMatch=@($m)}
$c=@{id='CVE-2000-9999';configurations=@(@{nodes=@($n)})}
$d=@{vulnerabilities=@(@{cve=$c})}
$r=Convert-Nvd $d
if($r.key -ne 'google:chrome'){throw 'CPE'}
foreach($v in '1.0','1.99','2.0','0.9','2.0rc','1'){
 $expected=if($v -in '1.0','1.99'){'Dans la plage'}elseif($v -in '2.0','0.9'){'Hors plage'}else{'Inconnu'}
 if((Test-Range $v $r x64 '') -ne $expected){throw $v}
}
if((Test-Range '1.5' $r x86 '') -ne 'Inconnu'){throw 'Architecture'}
$n.operator='AND'
if((Test-Range '1.5' (Convert-Nvd $d) x64 '') -ne 'Dans la plage'){throw 'AND unaire'}
$os=@{criteria='cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*';vulnerable=$false}
$other=@{operator='OR';cpeMatch=@($os)}
$cfg=$c.configurations[0];$cfg.operator='AND';$cfg.nodes=@($n,$other)
if((Convert-Nvd $d).conditional){throw 'Windows'}
$os.versionStartIncluding='10'
if(!(Convert-Nvd $d).conditional){throw 'Windows imprécis'}
$cfg.operator='OR'
if((Convert-Nvd $d).conditional){throw 'Alternative indépendante'}
$cfg.negate=$true
if(!(Convert-Nvd $d).conditional){throw 'Négation'}
$c.configurations=@(@{nodes=@($n)})
'OK NVD contextes'
$c.vulnStatus='Rejected'
if(Convert-Nvd $d){throw 'Retrait'}
if((Get-Identity 'Google Chrome' 'Inconnu') -or (Get-Identity 'Google Chrome' 'Google LLC') -ne 'google:chrome'){throw 'Identité'}
'OK CVE'
Add-Type -Path (Resolve-Path Protocol.cs).Path
foreach($i in -1,0,4,35,36,39,89,93,106,108,109,128,129){
 $gate=[ReplyGate]::new()
 $b=New-Object byte[] 129
 [Text.Encoding]::ASCII.GetBytes('SL35').CopyTo($b,0)
 $gate.Challenge().CopyTo($b,4)
 $b[109]=1
 if($i -eq 129){$b=$b[0..127]}elseif($i -ge 0){$b[$i]=$b[$i] -bxor 64}
 try{[void]$gate.Accept($b);if($i -ne -1){throw 'Accepté'}}catch [FormatException]{if($i -eq -1){throw}}
 try{[void]$gate.Accept($b);throw 'Rejeu'}catch [FormatException]{}
}
'OK protocole'

$c.vulnStatus='Analyzed';$n.operator='OR'
$m.versionStartExcluding='1.1'
if((Test-Range '1.5' (Convert-Nvd $d) x64 '') -ne 'Inconnu'){throw 'Contradiction'}
$m.Remove('versionStartExcluding')
$m.criteria='cpe:2.3:a:google:chrome:*:*:*:*:*:linux:*:*'
if((Test-Range '1.5' (Convert-Nvd $d) x64 '') -ne 'Inconnu'){throw 'Plateforme'}
$m.criteria='cpe:2.3:a:google:chrome:*:*:*:*:*:windows:*:*'
$m.Remove('versionStartIncluding');$m.Remove('versionEndExcluding')
$m.versionStartExcluding='1.0';$m.versionEndIncluding='2.0'
if((Test-Range '1.0' (Convert-Nvd $d) x64 '') -ne 'Hors plage' -or (Test-Range '2.0' (Convert-Nvd $d) x64 '') -ne 'Dans la plage'){throw 'Bornes inversées'}
if((Get-Identity 'Python 3.12.8 Standard Library (64-bit)' 'Python Software Foundation') -ne 'local:python-component'){throw 'Composant'}
'OK cas limites'




foreach($i in 90,94,98,102,113,117,121,125){
 foreach($badValue in -2,1000001){
  $gate=[ReplyGate]::new()
  $buf=New-Object byte[] 129
  [Text.Encoding]::ASCII.GetBytes('SL35').CopyTo($buf,0)
  $gate.Challenge().CopyTo($buf,4)
  $buf[109]=1
  [BitConverter]::GetBytes([int]$badValue).CopyTo($buf,$i)
  try{[void]$gate.Accept($buf);throw 'Compteur accepté'}catch [FormatException]{}
 }
}
'OK 16 compteurs hors bornes rejetés'
if($env:SECLAB_TEST_EXPIRY -eq '1'){
 $gate=[ReplyGate]::new()
 $buf=New-Object byte[] 129
 [Text.Encoding]::ASCII.GetBytes('SL35').CopyTo($buf,0)
 $gate.Challenge().CopyTo($buf,4)
 $buf[109]=1
 Start-Sleep -Seconds 16
 try{[void]$gate.Accept($buf);throw 'Délai ignoré'}catch [FormatException]{}
 'OK délai dépassé'
}








if((Compare-Package 'mozilla:firefox' 'WinGet Google.Chrome' Firefox '1.0') -ne 'Conflit WinGet'){throw 'Paquet'}
if((Compare-Package 'python:python' 'WinGet Python.Python.3.12' Python '3.11.9') -ne 'Conflit de branche'){throw 'Branche'}
if((Compare-Package '7-zip:7-zip' 'MSI' '7-Zip 26.01 (x64)' '25.01') -ne 'Conflit de version'){throw 'Version'}
'OK identités'




[ChannelTest]::Verify()
'OK canal local, ACL, PID et rejeu'







& {
 function Fingerprint($value){$value}
 function Get-VerifiedInstall { @('python:python','3.13.17','x64','Test PSF') }
 $script:software=@{}
 Add-Software 'Python 3.13.17' '?' 'Python Software Foundation' 'test' 'WinGet Python.Python.3.13'
 $p=@($script:software.Values)[0]
 if($p.key -ne 'python:python' -or $p.label -ne 'Python 3.13.17 · x64' -or $p.version -ne '3.13.17'){throw 'Python PSF'}
 $script:software=@{}
 Add-Software 'Python 3.13.17' '?' 'Python Software Foundation' 'test' 'WinGet Python.Python.3.12'
 if(@($script:software.Values)[0].key){throw 'Python branche incorrecte'}
}
'OK Python PSF simulé et conflit WinGet'
& {
 $vc='microsoft:visual_c\+\+_redistributable'
 $vendor='Microsoft Corporation'
 $name='Microsoft Visual C++ v14 Redistributable (x64) - 14.41.12345'
 if((Get-Identity $name $vendor) -ne $vc -or (Get-Identity $name 'Inconnu')){throw 'Redistribuable'}
 if((Compare-Package $vc 'MSI' $name '14.41.12345.0') -or (Compare-Package $vc 'MSI' $name '14.41.12344') -notlike 'Conflit*'){throw 'Version MSI'}
 if((Get-Identity 'Microsoft Visual C++ 2022 X64 Additional Runtime - 14.41.12345' $vendor) -ne 'local:vc-runtime'){throw 'Héritage abusif'}
 if((Get-Identity 'Windows Subsystem for Linux' $vendor) -ne 'microsoft:windows_subsystem_for_linux'){throw 'WSL'}
 if((Get-Identity 'Windows Subsystem for Linux' 'Autre')){throw 'Éditeur WSL'}
 if((Get-Identity 'FFmpeg' 'Gyan') -ne 'ffmpeg:ffmpeg' -or (Get-Identity 'FFmpeg' 'Autre')){throw 'FFmpeg'}
}
'OK distinction paquet Visual C++ / composant, WSL et FFmpeg'

Add-Type -Path (Resolve-Path Review.cs).Path
& {
 $board=[ReviewIndex]::new()
 $id='CVE-2024-43590'
 # Synthetic file resources. No host files are inspected by these cases.
 foreach($case in @(
  'x86|9|WinSxS|msvcr90.dll|9.0.30729.9635|9.0.30729.6161|1|2',
  'x64|10|System32|msvcr100.dll|10.0.40219.325|10.0.40219|3|1',
  'x86|11|SysWOW64|msvcr110.dll|11.0.51106.1|11.0.61030|3|1',
  'x64|11|System32|msvcr110.dll|11.0.60610.1|11.0.61030|3|1',
  'x64|12|System32|msvcr120.dll|12.0.40664.0|12.0.30501|3|1',
  'x86|14|SysWOW64|vcruntime140.dll|14.44.35211.0|14.44.35211|1|2',
  'x64|14|System32|vcruntime140.dll|14.50.35719.0|14.50.35719|1|2'
 )){
  $cpu,$major,$origin,$file,$actual,$pkg,$rank,$status=$case.Split('|')
  $board.Observe($cpu,[int]$major,$origin,$file,$cpu,$actual)
  $board.Visual($cpu,$pkg,[int]$rank,'Test')
  $board.Visual($cpu,$pkg,[int]$rank,'Test')
  $entries=@($board.List()|Where-Object {$_.Id -eq $id -and $_.Product -eq "Visual C++ $cpu · paquet $pkg"})
  if($entries.Count -ne 1 -or $entries[0].Status -ne [int]$status -or !$entries[0].Evidence.Contains($actual)){throw "VC $case"}
 }
 if($board.Evidence(14,'x86').Contains('14.50') -or $board.Evidence(11,'x64').Contains('51106')){throw 'Architecture'}
 if(@($board.List()|Where-Object Status -eq 6).Count -ne 1 -or @($board.List()|Where-Object Status -eq 5).Count -ne 5){throw 'Support ou révision publiée'}
 if([ReviewIndex]::Bucket([Finding[]]@($board.List()|Where-Object Id -eq $id)) -ne 1){throw 'Ancien paquet masqué'}
 $missing=[ReviewIndex]::new()
 $missing.Visual('x64','14.40.33816',1,'Test')
 if($missing.List()[0].Status -ne 4){throw 'Absence interprétée'}
 $mixed=[ReviewIndex]::new()
 $mixed.Observe('x86',14,'System32','test.dll','x64','14.50.35719')
 $mixed.Visual('x86','14.50.35719',1,'Test')
 if($mixed.List()[0].Status -ne 4){throw 'PE incohérent'}
 $mixed.Observe('x64',14,'System32','vcruntime140.dll','x64','14.50.35719')
 $mixed.Observe('x64',14,'WinSxS','vcruntime140.dll','x64','14.30.0')
 $mixed.Visual('x64','14.50.35719',1,'Test')
 if(@($mixed.List()|Where-Object Status -ne 4).Count){throw 'Copies divergentes'}
 if([ReviewIndex]::Url('CVE-2024-43590?x') -or ![ReviewIndex]::Url($id)){throw 'URL'}
 foreach($arch in 'x86','x64'){
  $bytes=New-Object byte[] 96
  $bytes[0]=77;$bytes[1]=90;$bytes[60]=64;$bytes[64]=80;$bytes[65]=69
  if($arch -eq 'x86'){$bytes[68]=76;$bytes[69]=1}else{$bytes[68]=100;$bytes[69]=134}
  if([ReviewIndex]::Machine([IO.MemoryStream]::new($bytes)) -ne $arch){throw 'Machine PE'}
 }
 'OK Visual C++ 2008-2013, v14, PE x86/x64, limites, copies, dédoublonnage'
}
& {
 function Read-Catalog {}
 function Connect-Bundles {}
 function Set-ParentLinks {}
 function Get-VerifiedInstall {}
 function Fingerprint($v){$v}
 function Note($k,$v){}
 function Risk($level,$title){$script:testRisk[$title]=$true}
 $script:software=@{};$script:covered=@{};$script:testRisk=@{}
 $rcBoard=[ReviewIndex]::new();$index=@{};$kevIds=@{};$historyIndex=$null
 $vc='microsoft:visual_c\+\+_redistributable'
 $index[$vc]=@([pscustomobject]@{id='CVE-2024-43590';lo='10.0.0';loEq=$true;hi='14.40.33816';hiEq=$false;arch='*';edition='*';exact='*';os='*';conditional=$false})
 foreach($v in '12.0.30501','12.0.40664'){
  Add-Software "Microsoft Visual C++ 2013 Redistributable (x64) - $v" "$v.0" 'Microsoft Corporation' $v
 }
 Add-Software 'Produit de test' '?' 'Inconnu' 'autre'
 $rcBoard.Observe('x64',12,'System32','msvcr120.dll','x64','12.0.40664.0')
 Show-Coverage
 if($script:testRisk.Count -ne 1 -or @($rcBoard.List()|Where-Object Status -eq 1).Count -ne 2 -or @($rcBoard.List()|Where-Object Status -eq 3).Count -ne 1){throw 'Agrégation du rapport'}
 'OK intégration NVD et produits sans règle'
}

& {
 $board=[ReviewIndex]::new()
 foreach($i in 10000..17599){$board.Add("CVE-2000-$i",2,'Exemple','hors plage','preuve locale','n.d.','n.d.','vérifier')}
 $board.Observe('x86',14,'SysWOW64','msvcp140.dll','x86','14.30.0.0')
 $board.Visual('x86','14.44.35211',1,'Test')
 if($board.Truncated -or $board.List().Count -ne 7601 -or @($board.List()|Where-Object Status -eq 4).Count -ne 1){throw 'Grande référence'}
 $board.Add('CVE-2000-9999',2,'Exemple',('x'*5500001),'preuve','n.d.','n.d.','test')
 $board.Add('CVE-2000-9998',1,'Exemple','piste','preuve','n.d.','n.d.','test')
 if(!$board.Truncated -or $board.List()[0].Status -ne 1){throw 'Priorité des cas ouverts'}
 'OK volume et conservation des alertes après limite des exclusions'
}

& {
 . ([scriptblock]::Create((Get-Content Catalogues.ps1 -Raw -Encoding UTF8)))
 foreach($family in 'Git','TeamViewer','Node.js','7-Zip'){
  $raw=@($rules|Where-Object {$_.StartsWith($family+'|')})[0]
  $rule=Parse-Rule $raw
  if((Verdict $rule $family $rule[2] $false) -ne 'Potentielle'){throw "Contexte $family"}
  if((Verdict $rule $family '?' $true) -ne 'Non vérifié'){throw "Version $family"}
 }
 'OK autres familles · Git, TeamViewer, Node.js, 7-Zip'
}

if(![ReviewIndex]::Matches('1.2.3','1.2.3.0','x64','x64') -or [ReviewIndex]::Matches('1.2.3','1.2.3.1','x64','x64') -or [ReviewIndex]::Matches('1.2.3','1.2.3','x64','x86')){throw 'Fichier contradictoire'}
& {
 $rcBoard=[ReviewIndex]::new()
 $entry=[pscustomobject]@{PSChildName='{00000000-0000-0000-0000-000000000000}'}
 $entry|Add-Member ScriptMethod GetValue {1}
 $unmapped=[pscustomobject]@{key=[System.Management.Automation.Internal.AutomationNull]::Value}
 Compare-LocalFiles $unmapped $entry
 'OK produit sans identité'
 $item=[pscustomobject]@{disk='';disputed=$false;label='Test';key='nodejs:node.js';version='999.0.0';arch='x64'}
 if($env:USERNAME -like 'WDAGUtilityAccount*'){
  Compare-LocalFiles $item $entry
  if(!$item.disputed -or $item.disk -notlike '*MSI déclaré*'){throw 'Entrée résiduelle'}
  'OK entrée MSI sans concordance'
 }
}
'OK versions commerciales, fichier et PE'
