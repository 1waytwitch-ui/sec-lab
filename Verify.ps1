param([Parameter(Mandatory=$true)][string]$Folder)
$ErrorActionPreference='Stop'
$expected=@('SEC-LAB-Portable-1.0.0.zip','SEC-LAB-Setup-1.0.0.exe','SEC-LAB-Sources-1.0.0.zip')
$manifest=Join-Path $Folder 'SHA256SUMS.txt'
foreach($p in $Folder,$manifest){if((Get-Item -LiteralPath $p -Force).Attributes -band 1024){throw 'Lien refusé'}}
$seen=@{}
foreach($line in Get-Content -LiteralPath (Join-Path $Folder 'SHA256SUMS.txt')){
 if($line -cnotmatch '^([A-F0-9]{64})  ([A-Za-z0-9.-]+)$'){throw 'Format'}
 $name=$Matches[2];$hash=$Matches[1]
 if($name -cnotin $expected -or $seen[$name]){throw 'Fichier inattendu'}
 $path=Join-Path $Folder $name
 if(((Get-Item -LiteralPath $path).Attributes -band 1024) -or (Get-FileHash -LiteralPath $path).Hash -cne $hash){throw "Intégrité $name"}
 $seen[$name]=$true
 "OK $name"
}
if($seen.Count -ne 3){throw 'Manifeste incomplet'}
