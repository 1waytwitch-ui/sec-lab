$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$dest=Join-Path (Split-Path -Parent $PSScriptRoot) 'Distribution-1.0.0'
if(!(Test-Path -LiteralPath $dest)){New-Item $dest -ItemType Directory|Out-Null}
if((Get-Item -LiteralPath $dest).Attributes -band 1024){throw 'Lien'}
foreach($entry in 'SEC-LAB.exe','SEC-LAB.ico','Setup.cs','Guide.md','Dependances.md','Pin.cs','SHA256SUMS.txt'){
 if((Test-Path -LiteralPath $entry) -and ((Get-Item -LiteralPath $entry -Force).Attributes -band 1024)){throw 'Lien'}
}
if(@(Get-ChildItem -LiteralPath $dest -Force).Count){throw 'Utiliser un dossier de livraison neuf'}
$hash=(Get-FileHash SEC-LAB.exe).Hash
$pin=($hash -replace '(..)(?!$)','$1-')
Set-Content Pin.cs ('static class Pin { public const string Value="'+$pin+'"; }') -Encoding UTF8
& "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /win32icon:SEC-LAB.ico "/out:$dest\SEC-LAB-Setup-1.0.0.exe" /resource:SEC-LAB.exe,Payload /reference:System.Windows.Forms.dll Setup.cs Pin.cs
if($LASTEXITCODE){throw 'Compilation Setup'}
$files='SEC-LAB.exe','Guide.md','Dependances.md','Methode.md','PRIVACY.md'
$files|ForEach-Object {"$((Get-FileHash $_).Hash)  $_"}|Set-Content SHA256SUMS.txt -Encoding ASCII
Add-Type -AssemblyName System.IO.Compression.FileSystem
function New-Distribution($name,$items){
 $path=Join-Path $dest $name
 $archive=[IO.Compression.ZipFile]::Open($path,'Create')
 try{
 foreach($f in $items){
  $item=Get-Item -Force -LiteralPath $f
  for($dir=$item.Directory;$dir;$dir=$dir.Parent){if($dir.Attributes -band 1024){throw "Lien parent"}}
  if(($item).Attributes -band 1024){throw 'Lien'}
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Resolve-Path $f).Path,$f)
 }
 }finally{$archive.Dispose()}
 $archive=[IO.Compression.ZipFile]::OpenRead($path)
 try{
 if($archive.Entries.Count -ne $items.Count){throw 'Nombre de fichiers'}
 foreach($entry in $archive.Entries){
  if($entry.FullName -cnotin $items){throw 'Hors liste'}
  $stream=$entry.Open()
  try{if((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash $entry.FullName).Hash){throw 'Intégrité'}}finally{$stream.Dispose()}
 }
 }finally{$archive.Dispose()}
}
New-Distribution 'SEC-LAB-Portable-1.0.0.zip' ($files+'SHA256SUMS.txt')
New-Distribution 'SEC-LAB-Sources-1.0.0.zip' @('Score.cs','ScoreTests.ps1','Methode.md','README.md','SECURITY.md','PRIVACY.md','CONTRIBUTING.md','CHANGELOG.md','Build.md','Signature.md','Publication.md','Couverture.md','Audit.md','SBOM.cdx.json','Verify.ps1','.gitignore','.github/workflows/build.yml','Build.ps1','Display.manifest','Icon.ps1','Aliases.ps1','Correlation.ps1','Tests.ps1','Protocol.cs','Isolated.cs','Package.ps1','Advisories.cs','Dictionary.cs','Dependencies.cs','History.cs','Engine.cs','Activity.cs','Panel.cs','Repair.cs','Dashboard.cs','Remediation.cs','Start.cs','Legacy.cs','Trust.cs','Setup.cs','Entree.ps1','Fonctions.ps1','Catalogues.ps1','Extension.ps1','Collecte.ps1','Parite.ps1','Windows.ps1','Rapport.ps1','Guide.md','Dependances.md')
'SEC-LAB-Portable-1.0.0.zip','SEC-LAB-Setup-1.0.0.exe','SEC-LAB-Sources-1.0.0.zip'|ForEach-Object {"$((Get-FileHash "$dest\$_").Hash)  $_"}|Set-Content "$dest\SHA256SUMS.txt" -Encoding ASCII
Get-Content "$dest\SHA256SUMS.txt"
