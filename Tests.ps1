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
