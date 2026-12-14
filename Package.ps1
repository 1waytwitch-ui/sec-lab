$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$dest=Join-Path (Split-Path -Parent $PSScriptRoot) 'Distribution-1.0.0'
if(!(Test-Path -LiteralPath $dest)){New-Item $dest -ItemType Directory|Out-Null}
if((Get-Item -LiteralPath $dest).Attributes -band 1024){throw 'Lien'}
foreach($entry in 'SEC-LAB.exe','SEC-LAB.ico','Setup.cs','LICENSE','Guide.md','Dependances.md','Pin.cs','SHA256SUMS.txt'){
 if((Test-Path -LiteralPath $entry) -and ((Get-Item -LiteralPath $entry -Force).Attributes -band 1024)){throw 'Lien'}
}
if(@(Get-ChildItem -LiteralPath $dest -Force).Count){throw 'Utiliser un dossier de livraison neuf'}
$hash=(Get-FileHash SEC-LAB.exe).Hash
$pin=($hash -replace '(..)(?!$)','$1-')
$licenseHash=(Get-FileHash LICENSE).Hash -replace '(..)(?!$)','$1-'
Set-Content Pin.cs ('static class Pin { public const string Value="'+$pin+'"; public const string License="'+$licenseHash+'"; }') -Encoding UTF8
& "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /win32icon:SEC-LAB.ico "/out:$dest\SEC-LAB-Setup-1.0.0.exe" /resource:SEC-LAB.exe,Payload /resource:LICENSE,LICENSE /reference:System.Windows.Forms.dll Setup.cs Pin.cs
if($LASTEXITCODE){throw 'Compilation Setup'}
$files='SEC-LAB.exe','LICENSE','docs/PRIVACY-TECHNICAL.md','Guide.md','Dependances.md','Methode.md','PRIVACY.md'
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
New-Distribution 'SEC-LAB-Sources-1.0.0.zip' @(
 '.github/workflows/build.yml',
 '.github/workflows/pages.yml',
 '.gitignore',
 'Activity.cs',
 'Advisories.cs',
 'Aliases.ps1',
 'Audit.md',
 'Build.md',
 'Build.ps1',
 'CHANGELOG.md',
 'CONTRIBUTING.md',
 'Catalogues.ps1',
 'Collecte.ps1',
 'Correlation.ps1',
 'Couverture.md',
 'Dashboard.cs',
 'Dependances.md',
 'Dependencies.cs',
 'Dictionary.cs',
 'Display.manifest',
 'Engine.cs',
 'Review.cs',
 'Findings.cs',
 'Entree.ps1',
 'Extension.ps1',
 'Fonctions.ps1',
 'Guide.md',
 'History.cs',
 'Icon.ps1',
 'Isolated.cs',
 'LICENSE',
 'Legacy.cs',
 'Methode.md',
 'PRIVACY.md',
 'Package.ps1',
 'Panel.cs',
 'Parite.ps1',
 'Protocol.cs',
 'Publication.md',
 'README.fr.md',
 'README.md',
 'Rapport.ps1',
 'Remediation.cs',
 'Repair.cs',
 'SBOM.cdx.json',
 'SECURITY.md',
 'Score.cs',
 'ScoreTests.ps1',
 'Setup.cs',
 'Signature.md',
 'Start.cs',
 'Tests.ps1',
 'Trust.cs',
 'Verify.ps1',
 'Windows.ps1',
 'assets/banner.svg',
 'docs/METHODOLOGY.md',
 'docs/PRIVACY-TECHNICAL.md',
 'docs/SECURITY-TECHNICAL.md',
 'docs/TECHNICAL-README.md',
 'website/.nojekyll',
 'website/dashboard.png',
 'website/docs/Audit.md',
 'website/docs/Bilan.md',
 'website/docs/Build.md',
 'website/docs/CHANGELOG.md',
 'website/docs/CONTRIBUTING.md',
 'website/docs/Couverture.md',
 'website/docs/Dependances.md',
 'website/docs/Guide.md',
 'website/docs/LICENSE',
 'website/docs/Methode.md',
 'website/docs/PRIVACY.md',
 'website/docs/Provenance.json',
 'website/docs/Publication.md',
 'website/docs/README.md',
 'website/docs/SBOM.cdx.json',
 'website/docs/SECURITY.md',
 'website/docs/Signature.md',
 'website/index.html',
 'website/mark.svg',
 'website/results.js',
 'website/scope.svg',
 'website/site.css',
 'website/site.js'
)
'SEC-LAB-Portable-1.0.0.zip','SEC-LAB-Setup-1.0.0.exe','SEC-LAB-Sources-1.0.0.zip'|ForEach-Object {"$((Get-FileHash "$dest\$_").Hash)  $_"}|Set-Content "$dest\SHA256SUMS.txt" -Encoding ASCII
Get-Content "$dest\SHA256SUMS.txt"
