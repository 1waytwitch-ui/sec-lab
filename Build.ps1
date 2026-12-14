$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
if(![Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1'){throw 'Windows PowerShell 5.1 x64 requis'}
foreach($f in 'Engine.txt','SEC-LAB.ico','SEC-LAB.exe'){
 if(Test-Path -LiteralPath $f){throw "Construction attendue dans un dossier vierge ($f)"}
}
$fx="$env:windir\Microsoft.NET\Framework64\v4.0.30319"
$refs=@('System.Security','System.Web.Extensions','System.Xaml','System.Core','System')|ForEach-Object {"/r:$fx\$_.dll"}
$refs+=@('PresentationCore','PresentationFramework','WindowsBase')|ForEach-Object {"/r:$fx\WPF\$_.dll"}
$refs+="/r:$env:windir\Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll"
& ([scriptblock]::Create((Get-Content .\Icon.ps1 -Raw -Encoding UTF8)))
$refs+='/r:System.Drawing.dll','/r:System.Windows.Forms.dll'
$body=('Entree','Fonctions','Extension','Catalogues','Aliases','Correlation','Collecte','Parite','Windows','Rapport'|ForEach-Object {Get-Content "$_.ps1" -Encoding UTF8 -Raw}) -join [Environment]::NewLine
# Toutes les fonctions sont définies avant le premier appel.
$pos=$body.IndexOf('Assert-Local $dir')
$stop=$body.IndexOf('function Assert-Local')
$pre=$body.Substring($pos,$stop-$pos)
$body=$body.Remove($pos,$stop-$pos).Replace('$area=''Protection Windows''',$pre+'$area=''Protection Windows''')
$errors=$null
[void][Management.Automation.Language.Parser]::ParseInput($body,[ref]$null,[ref]$errors)
if($errors){throw ($errors.Message -join ',')}
if($body -match '(?i)[a-z]:\\users\\|[CD]:\\|S-1-5-2[1]-\d+-|20\d{6}-\d{6}-\d{3}'){throw 'Référence locale'}
Set-Content Engine.txt $body -Encoding UTF8
& "$fx\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /win32icon:SEC-LAB.ico /win32manifest:Display.manifest /out:SEC-LAB.exe /resource:Engine.txt,Engine @refs Engine.cs Review.cs Findings.cs Score.cs Activity.cs Start.cs Panel.cs Repair.cs Dashboard.cs Remediation.cs Trust.cs Legacy.cs History.cs Dependencies.cs Dictionary.cs Advisories.cs /r:System.IO.Compression.dll /r:System.Runtime.Serialization.dll /r:System.Xml.dll
if($LASTEXITCODE){throw 'Compilation'}
Get-FileHash SEC-LAB.exe|Select-Object -ExpandProperty Hash
