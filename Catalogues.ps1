$rules=@(
 'Git|CVE-2026-100407|2.44.0.1|2.54.0.1|inclus|non publiée|4.4|Modérée|2026-09-28|wincred et usage OAuth à confirmer|https://github.com/git-for-windows/git/security/advisories/GHSA-v3h4-vrpr-rh9x'
 'TeamViewer|CVE-2025-41421|15.0.0|15.70.0|exclu|15.70|4.7|Modérée|2025-09-30|Full Client ou Host Windows et conditions locales|https://www.teamviewer.com/en-us/resources/trust-center/security-bulletins/tv-2025-1004/'
 'Git|CVE-2026-100408|2.43.0.1|2.54.0.1|inclus|non publiée|4.4|Modérée|2026-09-28|présence et emploi de wincred à vérifier|https://github.com/git-for-windows/git/security/advisories/GHSA-5j7x-r6vf-jhq2'
 foreach($ad in '11001','11002','55188'){
  $fix=if($ad -eq '55188'){'25.1.0'}else{'25.0.0'}
  $published=if($ad -eq '55188'){'2025-08-03'}else{'2025-07-05'}
  "7-Zip|CVE-2025-$ad|24.0.0|$fix|exclu|$fix|n.d.|Modérée|$published|Extraction de liens dans une archive · borne basse de revue conservatrice|https://www.7-zip.org/history.txt"
 }
 foreach($branch in '22.24.0','24.24.0','26.15.0'){
  $major=$branch.Split('.')[0]
  foreach($pair in '143941:HTTP/2 côté serveur','143942:TLS avec certificat client','143943:TLS et identité IPv6','143948:crypto et entrées externes','143884:gestion de session HTTP/2','143936:gestion mémoire HTTP/2','144275:configuration de proxy','143937:reprise TLS PSK','143938:TLS et SNI','143940:reprise de session TLS','143946:modèle de permissions','144276:agent HTTPS','144277:vérification TLS','143947:cache externe TLS','143949:transfert à un worker','144283:gestion des connexions TLS','123873:permissions de diagnostic V8'){
   $num,$context=$pair.Split(':')
   if(($num -eq '143946' -and $major -ne '26') -or ($num -in '143936','143949' -and $major -eq '22')){continue}
   $severity=if($num -in '143941','143942','143943','143948'){'Élevée'}elseif($num -eq '123873'){'Faible'}else{'Modérée'}
   "Node.js|CVE-2026-$num|$major.0.0|$branch|exclu|$branch|n.d.|$severity|2026-12-09|$context à confirmer|https://nodejs.org/en/blog/vulnerability/december-2026-security-releases"
  }
 }
)

function Parse-Rule([string]$line){
 $r=$line.Split('|')
 if($r.Count -ne 11 -or $r[0] -notin 'Git','TeamViewer','Node.js','7-Zip' -or $r[1] -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,8}$' -or $r[4] -notin 'inclus','exclu' -or $r[6] -notmatch '^(n\.d\.|[0-9]\.[0-9]|10\.0)$' -or $r[10] -notmatch '^https://(github\.com|www\.7-zip\.org|www\.teamviewer\.com|nodejs\.org)/[a-zA-Z0-9./-]+$'){throw 'Avis invalide'}
 if([version]$r[2] -ge [version]$r[3]){throw 'Intervalle invalide'}
 [void][datetime]::ParseExact($r[8],'yyyy-MM-dd',[cultureinfo]::InvariantCulture)
 return ,$r
}
function Verdict($r,$product,$version,$trusted){
 if($product -cne $r[0]){return 'Non applicable'}
 if($product -eq '7-Zip' -and $version -match '^\d+\.\d+$'){$version+='.0'}
 if($product -eq '7-Zip' -and $version -notmatch '^(24|25)\.'){return 'Non vérifié'}
 if($version -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}(\.windows\.\d{1,3}|\.\d{1,5})?$'){return 'Non vérifié'}
 $short=$version -match '^\d+\.\d+\.\d+$'
 if($product -eq 'Git' -and $short){$version+='.1'}
 if($product -ne 'Git' -and $version.Contains('.windows.')){return 'Non vérifié'}
 $v=[version]($version -replace '\.windows\.','.')
 if($v -lt [version]$r[2] -or $v -gt [version]$r[3] -or ($v -eq [version]$r[3] -and $r[4] -eq 'exclu')){return 'Non applicable'}
 if(!$trusted -or $product -eq 'TeamViewer' -or $product -eq '7-Zip' -or ($product -eq 'Git' -and $short) -or ($product -eq 'Node.js' -and $r[1] -eq 'CVE-2026-143943')){return 'Potentielle'}
 'Confirmée par version'
}
function Fresh([datetime]$date){
 $age=((Get-Date).Date-$date.Date).Days
 if($age -lt 0 -or $age -gt 30){return 'obsolète ou date incohérente'}
 'moins de 31 jours'
}
function Validate-Kev($j){
 if($j.count -isnot [int] -or $j.count -lt 100 -or $j.count -gt 30000 -or $j.vulnerabilities -isnot [array] -or $j.vulnerabilities.Count -ne $j.count -or $j.catalogVersion -notmatch '^\d{4}\.\d{2}\.\d{2}(\.\d+)?$'){throw 'Format KEV refusé'}
 $day=[datetime]::ParseExact($j.catalogVersion.Substring(0,10),'yyyy.MM.dd',[cultureinfo]::InvariantCulture)
 if($day.Date -gt (Get-Date).Date){throw 'Date future'}
 $ids=@{}
 foreach($v in $j.vulnerabilities){
  if($v.cveID -isnot [string] -or $v.cveID -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,8}$' -or $ids.ContainsKey($v.cveID)){throw 'CVE invalide'}
  $ids[$v.cveID]=$true
 }
 $ids
}
function Write-Record($path,$object){
 Assert-Local $dir
 Assert-Local $path
 [byte[]]$bytes=Seal ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $object -Depth 10 -Compress)))
 $f=[IO.File]::Open($path,'CreateNew','Write','None')
 try{$f.Write($bytes,0,$bytes.Length)}finally{$f.Dispose()}
}
function Read-Record($path){
 Assert-Local $path
 $f=[IO.File]::OpenRead($path)
 try{
  if($f.Length -gt 5MB -or $f.Length -lt 32){throw 'Taille refusée'}
  $b=New-Object byte[] $f.Length
  if($f.Read($b,0,$b.Length) -ne $b.Length){throw 'Lecture incomplète'}
 }finally{$f.Dispose()}
 [Text.Encoding]::UTF8.GetString([byte[]](Unseal $b)) | ConvertFrom-Json
}
function Last-File($extension){if($catalogDir -and $extension -in 'kev','NVD','NVD7','OSV','MSRC','GitHub','kb','Net6','Net8','Net9','Net10','throttle'){$dir=$catalogDir}
 Get-ChildItem -LiteralPath $dir -File -Filter "*.$extension" | Where-Object BaseName -Match '^[0-9]{8}-[0-9]{6}-[0-9]{3}$' | Sort-Object Name -Descending | Select-Object -First 1
}
function Refresh-Kev {
 $uri='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
 $req=[Net.HttpWebRequest]::Create($uri)
 $req.AllowAutoRedirect=$false
 $req.UseDefaultCredentials=$false
 $req.Proxy=$null
 $req.Timeout=15000
 $req.ReadWriteTimeout=10000
 $req.UserAgent='SEC-LAB/1.0.0'
 $response=$req.GetResponse()
 try{
  if([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt 12MB){throw 'HTTP'}
  $reader=[IO.StreamReader]::new($response.GetResponseStream(),[Text.Encoding]::UTF8)
  $buf=New-Object char[] 8192
  $sb=[Text.StringBuilder]::new()
  $timer=[diagnostics.stopwatch]::StartNew()
  while(($n=$reader.Read($buf,0,$buf.Length)) -gt 0){
   if($sb.Length+$n -gt 12MB -or $timer.Elapsed.TotalSeconds -gt 30){throw 'Limite'}
   [void]$sb.Append($buf,0,$n)
  }
  $j=$sb.ToString() | ConvertFrom-Json
  $ids=Validate-Kev $j
 }finally{$response.Dispose()}
 $priority=@($j.vulnerabilities|Where-Object {$_.vendorProject -match '^(Google|Microsoft|Apple|Mozilla|AnyDesk|TeamViewer|Adobe|7-Zip|WinRAR|Zoom|Oracle|Python|Node.js)$' -and $_.product -match 'Chrome|Edge|Firefox|Reader|Acrobat|Visual Studio|Runtime|AnyDesk|TeamViewer|Java|WinRAR|7-Zip|Zoom|Python|Node\.js'}|Sort-Object dateAdded -Descending|Select-Object -First 65 -ExpandProperty cveID)
 $old=Last-File kev
 if($old -and (Read-Record $old.FullName).edition -gt $j.catalogVersion){throw 'Retour de version'}
 $now=Get-Date -Format yyyyMMdd-HHmmss-fff
 if($old -and $old.BaseName.StartsWith($now.Substring(0,8))){
  $prior=Read-Record $old.FullName
  if($prior.edition -eq $j.catalogVersion -and !(Compare-Object @($prior.ids) @($ids.Keys))){return "KEV $($j.catalogVersion) inchangé"}
 }
 Write-Record "$dir\$now.kev" @{priority=$priority;edition=$j.catalogVersion;ids=@($ids.Keys);date=$now}
 "KEV $($j.catalogVersion) · $($ids.Count) CVE"
}
function Analyze-Inventory {
 foreach($raw in $rules){
  $r=Parse-Rule $raw
  $found=@($observed | Where-Object {$_.name -ceq $r[0]})
  foreach($app in $found){
   if($r[0] -eq 'Node.js' -and $app.version.Split('.')[0] -ne $r[2].Split('.')[0]){continue}
   $trusted=$app.trusted
   if($r[0] -eq 'Node.js'){
    $binary="$env:ProgramFiles\nodejs\node.exe"
    Assert-Local $binary
    $trusted=$trusted -and (Test-Path -LiteralPath $binary) -and ((Get-Item -LiteralPath $binary).VersionInfo.ProductVersion -eq $app.version)
   }
   if(!$app.validPublisher){$trusted=$false}
   $checked=$app.version
   if($r[0] -eq 'Git'){
    $binary="$env:ProgramFiles\Git\cmd\git.exe"
    $helper="$env:ProgramFiles\Git\mingw64\libexec\git-core\git-credential-wincred.exe"
    Assert-Local $binary;Assert-Local $helper
    if(Test-Path -LiteralPath $binary){
     $full=(Get-Item -LiteralPath $binary).VersionInfo.ProductVersion
     if($full -cmatch '^(\d+\.\d+\.\d+)\.windows\.\d+$' -and $Matches[1] -eq $app.version){$checked=$full}
    }
    $trusted=$trusted -and ($checked -match '\.windows\.') -and (Test-Path -LiteralPath $helper -PathType Leaf)
   }
   $result=Verdict $r $app.name $checked $trusted
   if($app.line -and $result -notin 'Non vérifié','Potentielle' -and $trusted){$script:covered[$app.line]=$true}
   $kev=if($kevIds.ContainsKey($r[1])){'Exploitation documentée par CISA'}elseif($kevIds.Count){'Non listée dans ce cache, exploitation inconnue'}else{'Exploitation inconnue'}
   $display=$result -replace "Confirmée par version","Version dans la plage, applicabilité à vérifier"
   $proof="$($app.name) $checked · $($r[1]) · $display"
   if($rcBoard){
    $kind=if($result -eq 'Non vérifié' -or (!$trusted -and $result -eq 'Non applicable')){4}elseif($result -eq 'Non applicable'){2}else{1}
    $why=if($kind -eq 1){'Plage compatible, contexte à vérifier'}elseif($kind -eq 2){'Version hors de la plage de ce bulletin'}else{'Identité, branche ou contexte insuffisant'}
    $rcBoard.Add($r[1],$kind,"$($app.name) $checked","$proof · $kev · $($r[10])",$why,$r[7],$r[5],"Examiner le bulletin et le contexte · $($r[9])")
   }
   $script:matchesLocal+=,[object[]]@($proof,$r[7],$r[6],$kev,$r[9],$r[5],$r[8],$r[10],$r[1],$result,$r[2],$r[3],$r[4],$r[0],$checked)
   if($result -in 'Potentielle','Confirmée par version'){
    $priority=if($kevIds.ContainsKey($r[1])){0}elseif($r[7] -eq 'Élevée'){1}elseif($r[7] -eq 'Faible'){3}else{2}
    Risk $priority "$($app.name) · $($r[1])" $proof $r[9] "Vérifier le bulletin et la correction · $($r[5])" 'Régression applicative' 'Test de compatibilité et copie de secours' 'Restaurer la version validée'
   }
  }
 }
}
function Component-Id($product,$version){
 if($version -notmatch '^\d+(\.\d+){1,3}(\.windows\.\d+)?$'){return 'Identité non établie'}
 switch -Exact ($product){
  'Node.js' {"cpe:2.3:a:nodejs:node.js:$($version):*:*:*:*:*:*:*"}
  'Git' {"pkg:github/git-for-windows/git@v$version"}
  '7-Zip' {"cpe:2.3:a:7-zip:7-zip:$($version):*:*:*:*:windows:*:*"}
  'TeamViewer' {"cpe:2.3:a:teamviewer:teamviewer:$($version):*:*:*:*:windows:*:*"}
  default {'Produit non couvert'}
 }
}
function Normalize-DotNet($doc,$branch){
 if($branch -notin '6.0','8.0','9.0','10.0' -or $doc.'channel-version' -cne $branch){throw 'Branche'}
 $prefix='^'+[regex]::Escape($branch)+'\.\d{1,4}$'
 $seen=@{};$rows=@()
 foreach($rel in $doc.releases){
  $v=$rel.'release-version'
  if($v -notmatch $prefix){continue}
  if($seen[$v] -or $rel.security -isnot [bool]){throw 'Version'}
  $seen[$v]=$true
  $ids=@(foreach($a in $rel.'cve-list'){
   if($a.'cve-id' -cnotmatch '^CVE-\d{4}-\d{4,8}$'){throw 'CVE'}
   $a.'cve-id'
  })
  if($rel.security -and !$ids.Count){throw 'Bulletin incomplet'}
  foreach($product in 'runtime','windowsdesktop'){
   if($rel.$product.version -ceq $v){$rows+=[pscustomobject]@{product=$product;version=$v;ids=$ids}}
  }
 }
 if(!$rows.Count -or !$seen[$doc.'latest-release'] -or !@($rows|Where-Object {$_.ids.Count}).Count){throw 'Catalogue incomplet'}
 $rows
}
function Read-Catalog($ext){if($catalogDir){$dir=$catalogDir}
 foreach($file in Get-ChildItem -LiteralPath $dir -Filter "*.$ext" -File|Where-Object BaseName -match '^\d{8}-\d{6}-\d{3}$'|Sort-Object Name -Descending|Select-Object -First 4){
  try{$obj=Read-Record $file.FullName;if($file.BaseName -le (Time-Id) -and $obj.name -eq $ext -and $obj.date -eq $file.BaseName -and $obj.ids.Count){return $obj}}catch{}
 }
}
function Update-Catalog($name){
 $prev=Read-Catalog $name
 if($prev -and [datetime]::ParseExact($prev.date,'yyyyMMdd-HHmmss-fff',$null) -gt (Get-Date).AddHours(-12)){return "$name · cache récent"}
 $script:modified=$null
 $script:since=$prev.modified
 try{
  $raw=Public-Json $name; $score=$null;if($name -in 'NVD','NVD7'){$score=Read-MetricScore $raw.vulnerabilities[0].cve}
  if($name -match '^Net(6|8|9|10)$'){
   $rows=@(Normalize-DotNet $raw "$($Matches[1]).0")
   $ids=@($rows|ForEach-Object {$_.ids}|Sort-Object -Unique)
  }else{$rows=@();$ids=@(Normalize-Feed $name $raw)}
 }catch{
  if(!$prev -or $_.Exception.Response.StatusCode -ne 304){throw}
  $ids=$prev.ids;$rows=$prev.rows;$score=$prev.score;$script:modified=$prev.modified
 }finally{$script:since=$null}
 if(!$ids.Count){throw 'Données vides'}
 if($prev.rows -and $name -like 'Net*'){
  foreach($prior in $prev.rows){if($prior.version -notin $rows.version){throw 'Catalogue tronqué'}}
 }
 $stamp=Time-Id
 $added=@($ids|Where-Object {$_ -notin $prev.ids}).Count
 Write-Record "$dir\$stamp.$name" @{name=$name;date=$stamp;ids=$ids;rows=$rows;modified=$script:modified;added=$added;score=$score}
 "$name · $($ids.Count) références · +$added"
}
function Get-DevPatch($name,$ver,$publisher,$scope){
 if($scope -ne 'HKCU:\SOFTWARE'){return}
 if($name -ceq 'Microsoft Visual Studio Code (User)' -and $publisher -ceq 'Microsoft Corporation' -and $ver -match '^1\.\d{1,4}\.\d{1,4}$'){
  $path="$env:LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe"
  $product='Visual Studio Code';$fix='1.136.2';$cve='CVE-2026-81376'
  $source='https://github.com/microsoft/vscode/security/advisories/GHSA-r2gr-w3c8-wvqv'
  $identity="cpe:2.3:a:microsoft:visual_studio_code:$($ver):*:*:*:*:*:*:*"
 }elseif($name -cmatch '^Python (3\.12\.\d{1,3}) \(64-bit\)$' -and $publisher -ceq 'Python Software Foundation'){
  $ver=$Matches[1];$path="$env:LOCALAPPDATA\Programs\Python\Python312\DLLs\pyexpat.pyd"
  $product='Python';$fix='3.12.8';$cve='CVE-2024-50602'
  $source='https://www.python.org/downloads/release/python-3128/'
  $identity="cpe:2.3:a:python:python:$($ver):*:*:*:*:*:*:*"
 }else{return}
 try{
  Assert-Local $path
  $pe=(Get-Item -LiteralPath $path).VersionInfo
  if($pe.CompanyName -cne $publisher -or $pe.ProductName -cne $product -or $pe.ProductVersion -cne $ver){return}
  if([version]$ver -lt [version]$fix){return}
  $kev=if($kevIds.ContainsKey($cve)){'référencée KEV'}else{'exploitation non établie'}
  "$identity · $cve · correctif documenté dès $fix · seuil atteint · $kev · $source"
 }catch{return}
}
function Read-MetricScore($cve){
 foreach($field in 'cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'){
  foreach($m in $cve.metrics.$field){
   $score=$m.cvssData.baseScore
   if($m.type -ceq 'Primary' -and $score -is [ValueType] -and $score -isnot [bool] -and $score -ge 0 -and $score -le 10 -and $m.cvssData.version -match '^(2\.0|3\.[01]|4\.0)$'){
    return "CVSS $($m.cvssData.version) · $score / 10"
   }
  }
 }
 'CVSS non vérifié'
}
function Get-BrowserPatch($name,$ver,$publisher,$scope){
 $publisher=([string]$publisher).Replace([char]160,[char]32)
 if($scope -notin 'HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node' -or $ver -notmatch '^\d{2,3}\.\d{1,4}\.\d{1,6}\.\d{1,5}$'){return}
 if($name -ceq 'Microsoft Edge' -and $publisher -ceq 'Microsoft Corporation'){
  $file=(Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft\Edge\Application\msedge.exe')
  $fix='128.0.2739.42';$source='https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnotes-security'
 }elseif($name -ceq 'Google Chrome' -and $publisher -ceq 'Google LLC'){
  $file=(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Google\Chrome\Application\chrome.exe')
  $fix='128.0.6613.84';$source='https://chromereleases.googleblog.com/2024/08/'
 }else{return}
 try{
  Assert-Local $file
  $info=(Get-Item -LiteralPath $file).VersionInfo
  if($info.CompanyName -cne $publisher -or $info.ProductName -cne $name -or $info.ProductVersion -cne $ver -or $info.OriginalFilename -ine [IO.Path]::GetFileName($file)){return}
  if([version]$ver -lt [version]$fix){return}
  if($rcBoard){$rcBoard.Add('CVE-2024-7971',2,"$name $ver","Version du fichier concordante · $source",'Seuil corrigé atteint pour cette copie','Non renseignée',$fix,'Vérifier les autres installations')}
  "$name · CVE-2024-7971 · Non applicable selon la version · seuil $fix · $source"
 }catch{return}
}
function Get-PatchEvidence($product,$v,$versions){
 if($v -notmatch '^6\.0\.\d{1,4}$' -or $product -notin 'runtime','windowsdesktop'){return}
 if($product -eq 'runtime'){$id='CVE-2023-36796';$fix='6.0.22';$issue=274}
 else{$id='CVE-2024-21409';$fix='6.0.29';$issue=303}
 $row=@($versions|Where-Object {$_.product -ceq $product -and $_.version -ceq $fix -and $id -cin $_.ids})
 if($row.Count -ne 1){return}
 $verdict=if([version]$v -ge [version]$fix){'Non applicable · seuil corrigé atteint'}else{'Version dans la plage · contexte à vérifier'}
 if($rcBoard){
  $kind=if([version]$v -ge [version]$fix){2}else{1}
  $rcBoard.Add($id,$kind,".NET $product $v","Fichier et catalogue .NET · $fix",$verdict,'Non renseignée',$fix,'Vérifier les dépendances et la branche')
 }
 "$id · $verdict · $fix · https://github.com/dotnet/announcements/issues/$issue"
}
function Get-RuntimeRecord($name,$publisher,$scope){
 if($scope -ne 'HKLM:\SOFTWARE' -or $publisher -cne 'Microsoft Corporation' -or $name -cnotmatch '^Microsoft (\.NET Runtime|Windows Desktop Runtime) - ((6|8|9|10)\.0\.\d{1,4}) \(x64\)$'){return}
 $v=$Matches[2];$branch=$Matches[3]
 $product=if($Matches[1] -eq '.NET Runtime'){'runtime'}else{'windowsdesktop'}
 $folder=if($product -eq 'runtime'){'Microsoft.NETCore.App'}else{'Microsoft.WindowsDesktop.App'}
 $bin=if($product -eq 'runtime'){'System.Private.CoreLib.dll'}else{'PresentationFramework.dll'}
 $path="$env:ProgramFiles\dotnet\shared\$folder\$v\$bin"
 try{
  Assert-Local $path
  if(!(Test-Path -LiteralPath $path -PathType Leaf)){return}
  $pe=(Get-Item -LiteralPath $path).VersionInfo.ProductVersion
  if(($pe -split '[+-]')[0] -cne $v){return}
  $catalog=Read-Catalog "Net$branch"
  if(!$catalog -or [datetime]::ParseExact($catalog.date,'yyyyMMdd-HHmmss-fff',$null) -lt (Get-Date).AddDays(-30)){return}
  $versions=@($catalog.rows|Where-Object product -eq $product)
  if(!($versions.version -contains $v)){return}
  $later=@($versions|Where-Object {[version]$_.version -gt [version]$v -and $_.ids.Count})
  $pkg="pkg:nuget/$folder.Runtime.win-x64@$v"
  $evidence=Get-PatchEvidence $product $v $versions
  if(!$evidence){$evidence='Applicabilité indéterminée'}
  [pscustomobject]@{package=$pkg;verified=($evidence -ne 'Applicabilité indéterminée');message="$pkg · $evidence · $($later.Count) publications de sécurité ultérieures de la branche · cache $($catalog.date)"}
 }catch{return}
}
function Public-Json([ValidateSet('Net6','Net8','Net9','Net10','NVD7','NVD','GitHub','OSV','MSRC','Batch','CNA','Delta')]$kind){
 $urls=@{
  Batch='https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2025-55188,CVE-2025-41421,CVE-2024-50602,CVE-2024-7971,CVE-2023-36796,CVE-2024-21409,CVE-2024-3094,CVE-2023-4863,CVE-2024-4761,CVE-2024-4671'
  CNA='https://cveawg.mitre.org/api/cve/CVE-2025-55188'
  NVD7='https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-55188'
  NVD='https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-41421'
  GitHub='https://api.github.com/repos/git-for-windows/git/security-advisories?per_page=30'
  OSV='https://api.osv.dev/v1/vulns/GHSA-c2qf-rxjj-qqgw'
  MSRC='https://api.msrc.microsoft.com/cvrf/v3.0/updates'
 }
 if($kind -match '^Net(6|8|9|10)$'){$urls[$kind]="https://builds.dotnet.microsoft.com/dotnet/release-metadata/$($Matches[1]).0/releases.json"}
 if($kind -eq 'Batch'){
  $baseIds=@(($urls.Batch -split '=')[-1] -split ',')
  $k=Last-File kev
  if($k){
   $list=@((Read-Record $k.FullName).priority|Where-Object {$_ -is [string] -and $_ -cmatch '^CVE-[0-9]{4}-[0-9]{4,8}$'}|Select-Object -First 65)
   $baseIds=@(($baseIds+$list)|Sort-Object -Unique)
  }
  $urls.Batch='https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds='+($baseIds -join ',')
 }
 if($kind -eq 'Delta'){
  if($offset -lt 0 -or $offset -gt 1900 -or $begin -isnot [datetime] -or $until -isnot [datetime]){throw 'Intervalle'}
  $urls.Delta='https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=100&startIndex='+$offset+'&lastModStartDate='+$begin.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')+'&lastModEndDate='+$until.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
 }
 $req=[Net.HttpWebRequest]::Create($urls[$kind])
 if($script:since){$req.IfModifiedSince=[datetime]::ParseExact($script:since,'r',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal)}
 $req.Proxy=$null;$req.AllowAutoRedirect=$false;$req.UseDefaultCredentials=$false
 $req.UserAgent='SEC-LAB/1.0.0';$req.Accept='application/json';$req.Timeout=10000;$req.ReadWriteTimeout=6000
 $resp=$req.GetResponse();if($resp.Headers["Last-Modified"]){$script:modified=$resp.LastModified.ToUniversalTime().ToString("r")}
 try{
  if([int]$resp.StatusCode -ne 200 -or $resp.ContentLength -gt 10MB){throw 'HTTP'}
  $reader=[io.streamreader]::new($resp.GetResponseStream())
  $buf=New-Object char[] 8192;$sb=[Text.StringBuilder]::new()
  $timer=[diagnostics.stopwatch]::StartNew()
  while(($n=$reader.Read($buf,0,$buf.Length)) -gt 0){
   if($sb.Length+$n -gt 10MB -or $timer.Elapsed.TotalSeconds -gt 20){throw 'Limite'}
   [void]$sb.Append($buf,0,$n)
  }
  $parsed=$sb.ToString() | ConvertFrom-Json
  if($kind -eq 'Batch' -and ($parsed.vulnerabilities.Count -ne $baseIds.Count -or (Compare-Object $baseIds @($parsed.vulnerabilities|ForEach-Object {$_.cve.id})))){throw 'Fiches manquantes'}
  $parsed
 }finally{$resp.Dispose()}
}
function Normalize-Feed($kind,$json){
 $ids=@()
 switch($kind){
  'NVD7' {
   if($json.vulnerabilities.Count -ne 1 -or $json.vulnerabilities[0].cve.id -cne 'CVE-2025-55188'){throw 'NVD7'}
   $ids+='CVE-2025-55188'
  }
  'NVD' {
   if($json.vulnerabilities.Count -ne 1 -or $json.vulnerabilities[0].cve.id -cne 'CVE-2025-41421'){throw 'NVD'}
   $ids+= 'CVE-2025-41421'
  }
  'OSV' {
   if($json.id -cne 'GHSA-c2qf-rxjj-qqgw' -or $json.withdrawn -or $json.aliases -notcontains 'CVE-2022-25883'){throw 'OSV'}
   $ids+='CVE-2022-25883'
  }
  'GitHub' {
   foreach($a in $json){
    if($a.ghsa_id -notmatch '^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$'){throw 'GitHub'}
    if($a.cve_id -and !$a.withdrawn_at){$ids+=$a.cve_id}
   }
  }
  'MSRC' {
   foreach($a in $json.value){if($a.ID -cmatch '^20\d\d-[A-Za-z]{3}$'){$ids+=$a.ID}}
  }
  default{throw 'Inconnu'}
 }
 if(!$ids.Count -or $ids.Count -gt 2000){throw 'Vide'}
 if($kind -ne 'MSRC'){
  foreach($id in $ids){if($id -isnot [string] -or $id -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,8}$'){throw 'Identifiant'}}
 }
 $ids | Sort-Object -Unique
}
function Refresh-All {if($catalogDir){$dir=$catalogDir}
 $results=@()
 $last=Last-File throttle
 if($last -and $last.LastWriteTimeUtc -gt [datetime]::UtcNow.AddMinutes(-15)){return 'Actualisation limitée à une tentative toutes les 15 minutes'}
 Write-Record "$dir\$(Time-Id).throttle" @{time=Time-Id}
 try{$k=Last-File kev;if(!$k -or $k.LastWriteTimeUtc -lt [datetime]::UtcNow.AddHours(-12)){$results+=Refresh-Kev}else{$results+='KEV récent'}}catch{$results+='KEV indisponible'}
 foreach($name in 'NVD','GitHub','OSV','MSRC','Net6','Net8','Net9','Net10','NVD7'){
  if($reportStage){$reportStage.Invoke($name)}
  Start-Sleep -Milliseconds 850
  try{$results+=Update-Catalog $name}catch{$results+="$name indisponible · $($_.Exception.GetType().Name)"}
 }
 try{Start-Sleep -Seconds 6;$results+=Sync-Rules}catch{$results+='Index NVD non actualisé'}
 try{Start-Sleep -Seconds 6;$results+=Sync-Delta}catch{$results+='NVD différentiel indisponible · ancien index conservé · '+$_.Exception.GetType().Name}
 if($historyIndex){
  if($reportStage){$reportStage.Invoke('Dictionnaire CPE')}
  try{$results+=$historyIndex.SyncCpe()}catch{$results+='Dictionnaire CPE indisponible · génération précédente conservée'}
  foreach($year in [datetime]::UtcNow.Year..2020){
   if($reportStage){$reportStage.Invoke("NVD historique $year")}
   try{$results+=$historyIndex.Sync($year)}catch{$results+="NVD $year indisponible · génération précédente conservée"}
  }
  foreach($source in 'seven42','psf421','epss42'){
   if($reportStage){$reportStage.Invoke($source)}
   try{$results+=$historyIndex.UpdateIntel($source)}catch{$results+="$source non actualisé · génération précédente conservée"}
  }
 }
 $results -join [Environment]::NewLine
}
function Feed-Coverage {
 $bySource=@{Net6=".NET 6";Net8=".NET 8";Net9=".NET 9";Net10=".NET 10";NVD7='7-Zip · avis 55188';MSRC='index des publications mensuelles, aucune applicabilité déduite';NVD='fiche TeamViewer';GitHub='avis publics Git for Windows, première page';OSV='alias npm semver, sans déduction de présence';kev='catalogue des exploitations connues'}
 foreach($name in 'MSRC','NVD','GitHub','OSV','NVD7','kev','Net6','Net8','Net9','Net10'){
  $f=Last-File $name
  $info='non disponible'
  if($f){
   try{
    $data=Read-Record $f.FullName
    $dt=[datetime]::ParseExact($f.BaseName,'yyyyMMdd-HHmmss-fff',$null)
    $correlated=@($matchesLocal | Where-Object {$_[8] -in $data.ids})
    $info="$($data.ids.Count) identifiants · $($dt.ToString('dd/MM/yyyy HH:mm')) · $(Fresh $dt)"
    if($data.score){$info+=" · $($data.score)"};if($name -notin 'MSRC','kb'){$info+=" · $($correlated.Count) correspondances avec les avis du poste"}
   }catch{$info="cache refusé · $($_.Exception.GetType().Name)"}
  }
  "$name · $($bySource[$name]) · $info"
 }
}
