function Resolve-Pair($name,$publisher){
 $pair=(Normalize-Label $publisher)+'|'+(Normalize-Label $name)
 switch -Regex ($pair){
  '^Microsoft Corporation\|Microsoft Visual C\+\+ ((2012|2013|2015(-20(17|19|22))?|2017|2019|2022|v14) Redistributable \(x(64|86)\) - |2010 x(64|86) Redistributable - |2008 Redistributable - x(64|86) )\d+\.\d+\.\d+(\.\d+)?$' {return 'microsoft:visual_c\+\+_redistributable'}
  '^Microsoft Corporation\|Windows Subsystem for Linux$' {return 'microsoft:windows_subsystem_for_linux'}
  '^Ubisoft\|Trials Rising$' {return 'local:trials-rising'}
  '^Gaijin Entertainment\|War Thunder$' {return 'local:war-thunder'}
  '^inZOI Studio\|inZOI$' {return 'local:inzoi'}
  '^Alfa Bravo Inc\|Combat Master$' {return 'local:combat-master'}
  '^Nadeo\|Trackmania$' {return 'local:trackmania'}
  '^Innersloth\|Among Us$' {return 'local:among-us'}
  '^Holotech Studios Inc\.\|Animaze$' {return 'local:animaze'}
  '^Voicemod Inc\., Sucursal en España\|Voicemod$' {return 'local:voicemod'}
  '^DJI\|DJI Assistant 2 \(Consumer Drones Series\) version V\d+\.\d+\.\d+\.\d+$' {return 'local:dji-assistant-consumer'}
  '^FS-FlightControl\.com\|FS-FlightControl \d+\.\d+\.\d+$' {return 'local:fs-flightcontrol'}
  '^SatoshiLabs\|Trezor Suite \d+\.\d+\.\d+$' {return 'local:trezor-suite'}
  '^Ledger Wallet Team\|Ledger Wallet \d+\.\d+\.\d+$' {return 'local:ledger-wallet'}
  '^Microsoft\|Microsoft Teams Meeting Add-in for Microsoft Office$' {return 'local:teams-meeting-addin'}
  '^NVIDIA Corporation\|(NvCpl|NVIDIA MessageBus 3 for NvApp|NVIDIA NvDLISR)$' {return 'local:nvidia-'+($Matches[1] -replace ' ','-')}
  '^Realtek\|Realtek Ethernet Controller Driver$' {return 'local:realtek-ethernet'}
  '^MSI\|MSI Center SDK$' {return 'local:msi-center-sdk'}
  '^AM Crypto\|VeraCrypt$' {return 'idrix:veracrypt'}
  '^Bytedance Pte\. Ltd\.\|CapCut$' {return 'bytedance:capcut'}
  '^Element\|Element$' {return 'element:element_desktop'}
  '^Microsoft Corporation\|Microsoft (Edge WebView2 Runtime|Windows Subsystem for Linux)$' {if($Matches[1] -like 'Edge*'){return 'microsoft:edge_webview2_runtime'};return 'microsoft:windows_subsystem_for_linux'}
  '^Mozilla\|Mozilla Firefox \(arm64 [\w-]+\)$' {return 'mozilla:firefox'}
  '^GitHub, Inc\.\|GitHub Desktop$' {return 'github:desktop'}
  '^The Document Foundation\|LibreOffice [\d.]+( \(x64\))?$' {return 'libreoffice:libreoffice'}
  '^KDE e\.V\.\|Krita \(x64\) [\d.]+$' {return 'kde:krita'}
  '^The GIMP Team\|GIMP [\d.]+$' {return 'gimp:gimp'}
  '^Blender Foundation\|Blender( [\d.]+)?$' {return 'blender:blender'}
  '^KeePass Password Safe\|KeePass Password Safe [\d.]+$' {return 'keepass:keepass'}
  '^qBittorrent project\|qBittorrent [\d.]+$' {return 'qbittorrent:qbittorrent'}
  '^The Wireshark developer community\|Wireshark [\d.]+ (64-bit|\(x64\))$' {return 'wireshark:wireshark'}
  '^Microsoft Corporation\|(OpenSSH|Copilot|Photos|Xbox Service|Microsoft GameInput|Microsoft Teams Meeting Add-in for Microsoft Office|Microsoft Edge WebView2 Runtime)$' {return 'local:ms-'+($Matches[1].ToLowerInvariant() -replace '[^a-z0-9]+','-')}
  '^Microsoft Corporation\|Microsoft OneDrive$' {return 'microsoft:onedrive'}
  '^NVIDIA Corporation\|NVIDIA (Pilote graphique|Graphics Driver) [0-9.]+$' {return 'nvidia:gpu_display_driver'}
  '^NVIDIA Corporation\|NVIDIA App [0-9.]+$' {return 'nvidia:nvidia_app'}
  '^NVIDIA Corporation\|NVIDIA (Virtual Audio|HD Audio Driver|Pilote audio HD|PhysX System Software|Logiciel système PhysX|Container|ShadowPlay|NvCpl|Install Application|Backend|Watchdog Plugin for NvContainer|Telemetry Client|User Container|AIUser Container|LocalSystem Container|Session Container|FrameView SDK|Platform Controllers and Framework|Update Core|NodeJS|Display Container)( [0-9.]+)?$' {return 'local:nvidia-'+($Matches[1].ToLowerInvariant() -replace '[^a-z0-9]+','-')}
  '^Advanced Micro Devices, Inc\.\|AMD (SBxxx SMBus Driver|PCI Driver|Ryzen Balanced Driver|GPIO2 Driver)$' {return 'local:amd-'+($Matches[1].ToLowerInvariant() -replace ' ','-')}
  '^Advanced Micro Devices, Inc\.\|AMD(_Chipset_Drivers| Chipset Software)$' {return 'amd:chipset_software'}
  '^Advanced Micro Devices, Inc\.\|AMD Ryzen Master SDK$' {return 'amd:ryzen_master_sdk'}
  '^Audacity Team\|Audacity( [0-9.]+)?$' {return 'audacityteam:audacity'}
  '^Blizzard Entertainment\|Battle\.net$' {return 'blizzard:battle.net'}
  '^Blizzard Entertainment\|Call of Duty$' {return 'local:call-of-duty'}
  '^Discord Inc\.?\|Discord$' {return 'discord:discord'}
  '^Electronic Arts\|EA app$' {return 'electronic_arts:ea_app'}
  '^Electronic Arts\|Battlefield(TM)? (2042|V|6|6 Open Beta)$' {return 'local:battlefield-'+($Matches[2] -replace ' ','-')}
  '^Epic Games, Inc\.\|Epic Games Launcher$' {return 'epicgames:epic_games_launcher'}
  '^Epic Games, Inc\.\|Epic Online Services$' {return 'epicgames:epic_online_services'}
  '^Epic Games, Inc\.\|(Epic Games )?Launcher Prerequisites \(x64\)$' {return 'local:epic-prerequisites'}
  '^Google( LLC| Inc\.?)?\|Google Earth Pro$' {return 'google:earth_pro'}
  '^Gyan\|FFmpeg$' {return 'ffmpeg:ffmpeg'}
  '^Inkscape( Project)?\|Inkscape$' {return 'inkscape:inkscape'}
  '^Intel Corporation\|Intel\(R\) Wireless Bluetooth\(R\)$' {return 'intel:wireless_bluetooth'}
  '^LM Studio\|LM Studio [0-9.+]+$' {return 'lmstudio:lm_studio'}
  '^Logitech\|Logitech G HUB$' {return 'logitech:g_hub'}
  '^MSI Co\., LTD\|MSI Afterburner [0-9.]+( Beta [0-9]+)?$' {return 'local:msi-afterburner'}
  '^Nefarius Software Solutions e\.U\.\|(HidHide|ViGEm Bus Driver)$' {return 'local:nefarius-'+($Matches[1] -replace ' ','-')}
  '^Obsidian\|Obsidian$' {return 'obsidian:obsidian'}
  '^Oracle (Corporation|America, Inc\.)\|Oracle (VM )?VirtualBox [0-9.]+$' {return 'oracle:vm_virtualbox'}
  '^Paradox Interactive\|Paradox Launcher v2$' {return 'local:paradox-launcher'}
  '^Python Software Foundation\|Python Launcher$' {return 'local:python-launcher'}
  '^Raspberry Pi Ltd\|Raspberry Pi Imager$' {return 'raspberrypi:rpi-imager'}
  '^Realtek Semiconductor (Corp\.?|Corporation)\|Realtek (Ethernet Controller|Audio) Driver$' {return 'local:realtek-'+($Matches[2] -replace ' ','-')}
  '^Rockstar Games\|(Grand Theft Auto V Legacy|Rockstar Games Launcher|Rockstar Games SDK)$' {return 'local:rockstar-'+($Matches[1] -replace ' ','-')}
  '^Telegram FZ-LLC\|Telegram Desktop$' {return 'telegram:telegram_desktop'}
  '^The GnuPG Project\|GNU Privacy Guard$' {return 'gnupg:gnupg'}
  '^The Gpg4win Project\|Gpg4win( \([0-9.]+\))?$' {return 'gpg4win:gpg4win'}
  '^Thrustmaster\|Thrustmaster TARGET$' {return 'local:thrustmaster-target'}
  '^Thrustmaster\|T\.Flight Hotas drivers$' {return 'local:thrustmaster-hotas'}
  '^Ubisoft\|Ubisoft Connect$' {return 'ubisoft:connect'}
  '^Valve\|Counter-Strike 2$' {return 'valve:counter-strike_2'}
  '^VB-Audio Software\|Voicemeeter, The Virtual Mixing Console$' {return 'local:voicemeeter'}
  '^VB-Audio Software\|VBCABLE, The Virtual Audio Cable$' {return 'local:vb-cable'}
  '^Frontier Developments\|Elite Dangerous$' {return 'local:elite-dangerous'}
  '^Unwinder\|RivaTuner Statistics Server [0-9.]+( Beta [0-9]+)?$' {return 'local:rivatuner'}
  '^SplitmediaLabs Limited\|VCam$' {return 'local:vcam'}
  '^Scopely\|Stumble Guys$' {return 'local:stumble-guys'}
  '^Daybreak Game Company\|PlanetSide 2$' {return 'local:planetside-2'}
 }
}

function Get-Channel($entry){
 if(!$entry){return ''}
 $msi=$entry.GetValue('WindowsInstaller',0,'DoNotExpandEnvironmentNames')
 $winget=$entry.GetValue('WinGetPackageIdentifier',$null,'DoNotExpandEnvironmentNames')
 if(!$winget){$winget=$entry.GetValue('WinGetPackageId',$null,'DoNotExpandEnvironmentNames')}
 if($winget -is [string] -and $winget -cmatch '^[a-zA-Z0-9._+-]{3,96}$'){return "WinGet $winget"}
 if($msi -eq 1 -and $entry.PSChildName -match '^\{[a-f0-9-]{36}\}$'){return 'MSI'}
 'Registre'
}
function Get-AppPackageSummary {
 $apps=@(Get-AppxPackage -ErrorAction Stop)
 $recognized=0
 foreach($x in $apps){
  if($x.Name -notin 'Microsoft.WindowsTerminal','Microsoft.PowerShell','Microsoft.DesktopAppInstaller','Microsoft.Windows.Photos','Microsoft.WindowsCalculator','Microsoft.WindowsNotepad','MicrosoftTeams','MSTeams','Microsoft.WindowsStore','Microsoft.VCLibs.140.00','Microsoft.Edge'){continue}
  if($x.Publisher -notmatch '^CN=Microsoft Corporation(,|$)' -or $x.SignatureKind -notin 'System','Store'){continue}
  $recognized++
  "$($x.Name) · $($x.Version) · $($x.Architecture) · $($x.SignatureKind)"
 }
 "$($apps.Count) paquets du compte · $recognized métadonnées Microsoft recoupées · hors dénominateur registre"
}







function Compare-Package($key,$channel,$name,$version){
 if($key -eq 'microsoft:visual_c\+\+_redistributable'){
  $named=Parse-Numeric (($name -split ' ')[-1])
  $installed=Parse-Numeric $version
  if(!$named -or !$installed -or $named -ne $installed){return 'Conflit de version Visual C++'}
 }
 if($name -match '^7-Zip ([0-9.]+) ' -and (Parse-Numeric $version) -and (Parse-Numeric $Matches[1]) -ne (Parse-Numeric $version)){return 'Conflit de version'}
 if($channel -notmatch '^WinGet (.+)$'){return ''}
 $id=$Matches[1]
 $map=@{'7zip.7zip'='7-zip:7-zip';'Mozilla.Firefox'='mozilla:firefox';'Mozilla.Thunderbird'='mozilla:thunderbird';'Google.Chrome'='google:chrome';'VideoLAN.VLC'='videolan:vlc_media_player';'Microsoft.Edge'='microsoft:edge';'Microsoft.VisualStudioCode'='microsoft:visual_studio_code';'Microsoft.PowerShell'='microsoft:powershell';'OpenJS.NodeJS'='nodejs:node.js';'OpenJS.NodeJS.LTS'='nodejs:node.js';'Gyan.FFmpeg'='ffmpeg:ffmpeg';'WinSCP.WinSCP'='winscp:winscp';'Git.Git'='gitforwindows:git';'OBSProject.OBSStudio'='obsproject:obs_studio';'RARLab.WinRAR'='rarlab:winrar';'Inkscape.Inkscape'='inkscape:inkscape'}
 if($id -match '^Python\.Python\.(3\.\d+)$'){
  $branch=$Matches[1]
  if($version -notlike "$branch.*"){return 'Conflit de branche'}
  $map[$id]='python:python'
 }
 if(!$map[$id]){return 'Paquet non recoupé'}
 if(!$key){return 'Identité non recoupée'}
 if($map[$id] -ne $key){return 'Conflit WinGet'}
 'Paquet concordant'
}







function Read-SignedProduct($path,$signer,$company){
 try{
  Assert-Local $path
  if(![IO.File]::Exists($path) -or [Trust]::Offline($path) -ne 0){return}
  $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($path))
  try{if($cert.GetNameInfo(0,$false) -ne $signer){return}}finally{$cert.Dispose()}
  $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($path)
  if($info.CompanyName -eq $company){return $info}
 }catch{}
}
function Get-VerifiedInstall($name,$publisher,$version){
 $homeApps=[Environment]::GetFolderPath('LocalApplicationData')
 $pf=[Environment]::GetFolderPath('ProgramFiles')
 $pair="$publisher|$name"
 switch -Regex ($pair){
  '^Python Software Foundation\|Python (3\.(\d{1,2})\.\d{1,3})$' {
   $release=$Matches[1];$minor=$Matches[2]
   if($version -ne '?' -and $version -ne $release){return}
   $folder="$homeApps\Python\pythoncore-3.$minor-64"
   $exe=Read-SignedProduct "$folder\python.exe" $publisher $publisher
   $dll=Read-SignedProduct "$folder\python3$minor.dll" $publisher $publisher
   if($exe.ProductVersion -ceq $release -and $dll.ProductVersion -ceq $release -and $exe.OriginalFilename -eq 'python.exe'){return @('python:python',$release,'x64','Python Install Manager · exécutable et DLL PSF concordants')}
  }
  '^\|Oracle VirtualBox ([0-9.]+)$' {
   if($Matches[1] -ne $version){return}
   $m=Read-SignedProduct "$pf\Oracle\VirtualBox\VirtualBox.exe" 'Oracle America, Inc.' 'Oracle and/or its affiliates'
   if($m.ProductVersion -like "$version.*"){return @('oracle:vm_virtualbox',$version,'','Oracle · révision de fichier concordante')}
  }
  '^Auteurs de Brave\|Brave$' {
   $m=Read-SignedProduct "$pf\BraveSoftware\Brave-Browser\Application\brave.exe" 'Brave Software, Inc.' 'Brave Software, Inc.'
   if($m.ProductVersion -eq $version -and $version -match '^\d+\.(1\.\d+\.\d+)$'){return @('brave:brave',$Matches[1],'','Brave · version produit extraite du quadruplet signé')}
  }
  '^Microsoft Corporation\|Microsoft Windows Desktop Runtime (\d+\.\d+\.\d+) \(x64\)$' {
   $release=$Matches[1]
   $m=Read-SignedProduct "$pf\dotnet\shared\Microsoft.WindowsDesktop.App\$release\PresentationCore.dll" '.NET' $publisher
   if($version -like "$release.*" -and $m.ProductVersion -like "$release-*"){return @('microsoft:.net',$release,'x64','Windows Desktop · PresentationCore concordant')}
  }
  '^Raspberry Pi Ltd\|Raspberry Pi Imager$' {
   $m=Read-SignedProduct "$pf\Raspberry Pi Ltd\Imager\rpi-imager.exe" 'Raspberry Pi Limited' 'Raspberry Pi Ltd'
   if($version -eq '?' -and $m.ProductVersion -match '^v(\d+\.\d+\.\d+)$'){return @('raspberrypi:rpi-imager',$Matches[1],'','Imager · exécutable signé')}
  }
  '^Blizzard Entertainment\|Battle\.net$' {
   $pf86=[Environment]::GetFolderPath('ProgramFilesX86')
   $m=Read-SignedProduct "$pf86\Battle.net\Battle.net Launcher.exe" 'Blizzard Entertainment, Inc.' 'Blizzard Entertainment'
   if($version -eq '?' -and $m.ProductVersion -match '^\d+\.\d+\.\d+\.\d+$'){return @('blizzard:battle.net',$m.ProductVersion,'','Version du lanceur signé seulement')}
  }
  '^Logitech\|Logitech G HUB$' {
   $m=Read-SignedProduct "$pf\LGHUB\lghub.exe" 'Logitech Inc' 'Logitech, Inc.'
   if($m.ProductVersion -match '^\d+\.\d+(\.\d+)?$' -and $version -eq '?'){return @('logitech:g_hub',$m.ProductVersion,'','Logitech · version du produit signé')}
  }
  '^LM Studio\|LM Studio (\d+\.\d+\.\d+)\+(\d+)$' {
   $release=$Matches[1];$rev=$Matches[2]
   $m=Read-SignedProduct "$homeApps\Programs\LM Studio\LM Studio.exe" 'Element Labs Inc.' 'LM Studio'
   if($m.FileVersion -ceq "$release+$rev" -and $version -eq '?'){return @('lmstudio:lm_studio',$release,'',"LM Studio · révision $rev conservée")}
  }
 }
}
function Set-ParentLinks($items){
 $bundles=@{}
 foreach($a in $items){
  if($a.key -eq 'microsoft:visual_c\+\+_redistributable' -and $a.publisher -eq 'Microsoft Corporation' -and $a.name -match '^Microsoft Visual C\+\+ .+ Redistributable \(x(64|86)\) - ([0-9.]+)$'){
   $version=Parse-Numeric $a.version
   if($version -and $version -eq (Parse-Numeric $Matches[2])){$k="$($a.arch)|$version";$bundles[$k]=@($bundles[$k])+@($a)}
  }
 }
 foreach($a in $items){
  if($a.key -eq 'local:vc-runtime' -and $a.name -match '^Microsoft Visual C\+\+ \d+ x(64|86) (Minimum|Additional) Runtime - ([0-9.]+)$'){
   $version=Parse-Numeric $a.version
   $itemsFound=@($bundles["$($a.arch)|$version"]|Where-Object {$_})
   if($version -and $version -eq (Parse-Numeric $Matches[3]) -and $itemsFound.Count -eq 1){$a.parent=$itemsFound[0].label;$a.channel+=' · bundle concordant, portée CVE non héritée'}
  }
 }
}






function Connect-Bundles($items){
 $links=@{};$verified=@()
 try{
  $parents=@{}
  foreach($u in Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction Stop){
   $name=$u.GetValue('DisplayName',$null,'DoNotExpandEnvironmentNames')
   if($name -notmatch '^Microsoft (Visual C\+\+ .+ Redistributable |Windows Desktop Runtime )' -or $u.GetValue('Publisher') -ne 'Microsoft Corporation'){continue}
   $parent=@($items|Where-Object {$_.name -eq $name -and $_.publisher -eq 'Microsoft Corporation' -and $_.key})
   if($parent.Count -ne 1){continue}
   foreach($id in $u.PSChildName,$u.GetValue('BundleProviderKey')){
    if($id -match '^\{[a-f0-9-]{36}\}$'){$parents[$id]=$parent[0]}
   }
  }
  $root='HKLM:\SOFTWARE\Classes\Installer\Dependencies'
  foreach($source in Get-ChildItem $root -ErrorAction Stop){
   if($source.PSChildName -notmatch '^(Microsoft\.VS\.VC_Runtime(Minimum|Additional)|Dotnet_CLI_(HostFxr|SharedHost)|dotnet_runtime_)'){continue}
   $component=$source.GetValue('DisplayName',$null,'DoNotExpandEnvironmentNames')
   $child=@($items|Where-Object {$_.publisher -eq 'Microsoft Corporation' -and $_.name -eq $component -and $_.key})
   if($child.Count -ne 1){continue}
   $app=$child[0]
   foreach($ref in Get-ChildItem -LiteralPath ($source.PSPath+'\Dependents') -ErrorAction SilentlyContinue){
    $p=$parents[$ref.PSChildName]
    if(!$p -or !$app.arch -or $app.arch -ne $p.arch){continue}
    if($app.key -eq 'local:vc-runtime' -and $p.key -eq 'microsoft:visual_c\+\+_redistributable'){
     $v=Parse-Numeric $source.GetValue('Version')
     if(!$v -or $v -ne (Parse-Numeric $app.version) -or $v -ne (Parse-Numeric $p.version)){continue}
    }elseif($app.key -in 'microsoft:.net','local:dotnet-component' -and $p.key -eq 'microsoft:.net'){
     if(!$component.Contains(" - $($p.version) (")){continue}
    }else{continue}
    $links[$app.token]=$p
   }
  }
 }catch{ return }
 foreach($app in $items){
  if(!$links[$app.token]){continue}
  $app.parent=$links[$app.token].label
  $app.channel+=' · relation Windows Installer vérifiée'
  $verified+="$($app.label) → $($app.parent)"
 }
 if($verified.Count){Note 'Parents · liens Windows Installer vérifiés' $verified}
}


