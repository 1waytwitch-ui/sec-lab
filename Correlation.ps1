function Normalize-Label([string]$s){
 if(!$s -or $s.Length -gt 250 -or $s -match '[\x00-\x1f\u202a-\u202e\u2066-\u2069]|://|@|[\\/]|(?i)password=|token=|[a-zA-Z0-9+]{48,}'){return ''}
 ($s.Normalize([Text.NormalizationForm]::FormKC) -replace '\s+',' ').Trim()
}
function Parse-Numeric([string]$v){
 if($v -cnotmatch '^\d{1,7}(\.\d{1,7}){1,3}$'){return}
 $parts=@($v.Split('.')|ForEach-Object {[int]$_})
 while($parts.Count -lt 4){$parts+=0}
 [version]($parts -join '.')
}
function Get-Identity($name,$publisher){
 $pair=Resolve-Pair $name $publisher
 if($pair){return $pair}
 $key=(Normalize-Label $publisher)+'|'+(Normalize-Label $name)
 switch -Regex ($key){
  '^Microsoft Corporation\|PowerShell [0-9.]+(-x64| \(x64\))?$' {'microsoft:powershell';break}
  '^Mozilla\|Mozilla Thunderbird \(x(64|86) [\w-]+\)$' {'mozilla:thunderbird';break}
  '^Oracle Corporation\|Java\(TM\) SE Development Kit [0-9.]+ \(64-bit\)$' {'oracle:jdk';break}
  '^Martin Prikryl\|WinSCP [\d.]+$' {'winscp:winscp';break}
  '^Simon Tatham\|PuTTY release [0-9.]+ \(64-bit\)$' {'putty:putty';break}
  '^FileZilla Project\|FileZilla Client [0-9.]+$' {'filezilla-project:filezilla';break}
  '^OBS Project\|OBS Studio$' {'obsproject:obs_studio';break}
  '^RustDesk\|RustDesk$' {'rustdesk:rustdesk';break}
  '^Microsoft Corporation\|Microsoft Visual C\+\+ [0-9 -]+.*(Redistributable|Minimum Runtime|Additional Runtime)[ x0-9().-]*$' {'local:vc-runtime';break}
  '^Microsoft Corporation\|Microsoft \.NET (Host|Host FX Resolver|Targeting Pack|AppHost Pack) - [0-9.]+ \(x(64|86)\)$' {'local:dotnet-component';break}
  '^Python Software Foundation\|Python [0-9.]+ (Standard Library|Executables|pip Bootstrap|Test Suite|Development Libraries|Documentation|Utility Scripts|Tcl/Tk Support|Add to Path|Core Interpreter) \((32|64)-bit\)$' {'local:python-component';break}
  '^Brave Software( Inc\.?)?\|Brave$' {'brave:brave';break}
  '^AnyDesk Software GmbH\|AnyDesk$' {'anydesk:anydesk';break}
  '^Zoom (Video )?Communications,? Inc\.?\|Zoom Workplace( \(64-bit\))?$' {'zoom:zoom';break}
  '^Google LLC\|Google Earth Pro$' {'google:earth_pro';break}
  '^Microsoft Corporation\|Microsoft Edge WebView2 Runtime$' {'local:webview2';break}
  '^win\.rar GmbH\|WinRAR [\d.]+ \((32|64)-bit\)$' {'rarlab:winrar';break}
  '^Google LLC\|Google Chrome$' {'google:chrome';break}
  '^Microsoft Corporation\|Microsoft Edge$' {'microsoft:edge';break}
  '^Microsoft Corporation\|Microsoft Visual Studio Code( \(User\))?$' {'microsoft:visual_studio_code';break}
  '^Tailscale Inc\.\|Tailscale$' {'tailscale:tailscale';break}
  '^Igor Pavlov\|7-Zip \d+\.\d+ \(x(64|86)\)$' {'7-zip:7-zip';break}
  '^Python Software Foundation\|Python \d+\.\d+\.\d+ \((32|64)-bit\)$' {'python:python';break}
  '^(Node\.js Foundation|OpenJS Foundation)\|Node\.js$' {'nodejs:node.js';break}
  '^Mozilla\|Mozilla Firefox \(x(64|86) [\w-]+\)$' {'mozilla:firefox';break}
  '^VideoLAN\|VLC media player$' {'videolan:vlc_media_player';break}
  '^TeamViewer( Germany)? GmbH\|TeamViewer( Host| Full Client)?$' {'teamviewer:teamviewer';break}
  '^Notepad\+\+ Team\|Notepad\+\+( \(64-bit x64\))?$' {'notepad-plus-plus:notepad\+\+';break}
  '^Malwarebytes\|Malwarebytes version [0-9.]+$' {'malwarebytes:malwarebytes';break}
  '^Docker Inc\.\|Docker Desktop$' {'docker:docker_desktop';break}
  '^Wireshark Foundation\|Wireshark [\d.]+ x64$' {'wireshark:wireshark';break}
  '^Microsoft Corporation\|Microsoft (Windows Desktop Runtime|\.NET Runtime) - \d+\.\d+\.\d+ \(x64\)$' {'microsoft:.net';break}
  '^The Git Development Community\|Git$' {'gitforwindows:git';break}
 }
}
function Test-Range($version,$rule,$arch,$edition){
 $v=Parse-Numeric $version
 if(!$v -or $rule.conditional -isnot [bool] -or $rule.conditional -or $rule.loEq -isnot [bool] -or $rule.hiEq -isnot [bool]){return 'Inconnu'}
 if($rule.id -and $rule.id -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,8}$'){return 'Inconnu'}
 if($rule.arch -ne '*' -and (!$arch -or $rule.arch -ine $arch)){return 'Inconnu'}
 if($rule.edition -ne '*' -and (!$edition -or $rule.edition -ine $edition)){return 'Inconnu'}
 if($rule.os -notin '*','windows'){return 'Inconnu'}
 if($rule.exact -ne '*'){
  $ex=Parse-Numeric $rule.exact
  if(!$ex -or $rule.lo -or $rule.hi){return 'Inconnu'}
  if($v -eq $ex){return 'Dans la plage'}
  return 'Hors plage'
 }
 if(!$rule.lo -and !$rule.hi){return 'Inconnu'}
 $lo=Parse-Numeric $rule.lo;$hi=Parse-Numeric $rule.hi
 if(($rule.lo -and !$lo) -or ($rule.hi -and !$hi) -or ($lo -and $hi -and $lo -ge $hi)){return 'Inconnu'}
 if(($lo -and ($v -lt $lo -or ($v -eq $lo -and !$rule.loEq))) -or ($hi -and ($v -gt $hi -or ($v -eq $hi -and !$rule.hiEq)))){return 'Hors plage'}
 'Dans la plage'
}
function Get-PlatformFact($m){
 if($m.vulnerable -ne $false -or $m.criteria -isnot [string]){return 0}
 if($m.criteria -cmatch '^cpe:2\.3:o:(linux|apple):'){return -1}
 if($m.criteria -ceq 'cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*' -and !$m.versionStartIncluding -and !$m.versionStartExcluding -and !$m.versionEndIncluding -and !$m.versionEndExcluding){return 1}
 0
}
function Merge-Facts($op,$facts,$negative){
 if(!$facts.Count -or $op -cnotin 'AND','OR'){return 0}
 $hit=if($op -ceq 'AND'){-1}else{1}
 $fact=if($facts -contains $hit){$hit}elseif($facts -contains 0){0}else{-$hit}
 if($negative){return -$fact}
 $fact
}
function Get-ContextFact($cfg,$node,$target){
 if($cfg.negate -or $node.negate -or $cfg.children -or $node.children -or $node.nodes -or $node.operator -cnotin 'AND','OR'){return 0}
 $root=$cfg.operator
 if(!$root -and $cfg.nodes.Count -eq 1){$root='OR'}
 if($root -cnotin 'AND','OR'){return 0}
 $facts=@(foreach($child in $cfg.nodes){
  $main=[object]::ReferenceEquals($node,$child)
  if(!$main -and $root -eq 'OR'){continue}
  if($child.nodes -or $child.children -or !$child.cpeMatch){0;continue}
  $terms=@(foreach($leaf in $child.cpeMatch){
   if($main -and [object]::ReferenceEquals($leaf,$target)){1}
   elseif(!$main -or $child.operator -eq 'AND'){Get-PlatformFact $leaf}
  })
  Merge-Facts $child.operator $terms $child.negate
 })
 Merge-Facts $root $facts $false
}
function Convert-Nvd($document){
 foreach($entry in $document.vulnerabilities){
  $c=$entry.cve
  if($c.id -isnot [string] -or $c.id -cnotmatch '^CVE-\d{4}-\d{4,8}$' -or $c.vulnStatus -in 'Rejected','Deferred'){continue}
  foreach($cfg in $c.configurations){
   foreach($node in $cfg.nodes){
    foreach($match in $node.cpeMatch){
     if($match.criteria -isnot [string] -or $match.criteria.Length -gt 512){continue}
     if($match.vulnerable -isnot [bool] -or !$match.vulnerable){continue}
     $parts=([string]$match.criteria).Split(':')
     if($parts.Count -ne 13 -or ($parts[0..2] -join ':') -cne 'cpe:2.3:a'){continue}
     $cond=($c.vulnStatus -in 'Awaiting Analysis','Undergoing Analysis' -or (Get-ContextFact $cfg $node $match) -ne 1 -or $parts[6] -ne '*' -or $parts[8] -ne '*' -or $parts[9] -ne '*' -or $parts[12] -ne '*' -or ($match.versionStartIncluding -and $match.versionStartExcluding) -or ($match.versionEndIncluding -and $match.versionEndExcluding))
     [pscustomobject]@{key=$parts[3]+':'+$parts[4];id=$c.id;exact=$parts[5];edition=$parts[7];os=$parts[10];arch=$parts[11];conditional=[bool]$cond;lo=([string]$match.versionStartIncluding+[string]$match.versionStartExcluding);hi=([string]$match.versionEndIncluding+[string]$match.versionEndExcluding);loEq=[bool]$match.versionStartIncluding;hiEq=[bool]$match.versionEndIncluding}
    }
   }
  }
 }
}
function Sync-Rules {
 $stamp=Time-Id
 $last=Last-File rules3
 if($last -and $last.BaseName -gt (Get-Date).AddHours(-12).ToString('yyyyMMdd-HHmmss-fff') -and $last.BaseName -le $stamp){
  try{if((Read-Record $last.FullName).rows.Count){return 'Index NVD récent'}}catch{}
 }
 $script:since=$null
 $doc=Public-Json Batch
 if(!$doc.vulnerabilities.Count -or $doc.vulnerabilities.Count -gt 100){throw 'Lot refusé'}
 $rows=@(Convert-Nvd $doc)
 if(!$rows.Count -or $rows.Count -gt 8000){throw 'Limite'}
 $cna='non disponible'
 try{
  $check=Public-Json CNA
  if($check.cveMetadata.cveId -ceq 'CVE-2025-55188' -and $check.cveMetadata.state -ceq 'PUBLISHED' -and $check.containers.cna.affected.Count){$cna='CVE-2025-55188 · publication CNA confirmée'}
 }catch{}
 $ids=@($doc.vulnerabilities|ForEach-Object {$_.cve.id}|Sort-Object -Unique)
 if($last){try{$prior=Read-Record $last.FullName}catch{$prior=$null};if($prior -and $prior.ids.Count -gt $ids.Count){throw 'Lot réduit'}}
 Write-Record "$dir\$stamp.rules3" @{schema=1;date=$stamp;ids=$ids;rows=$rows;cna=$cna}
 "$($ids.Count) fiches NVD · $($rows.Count) plages · CVE.org $cna"
}
function Get-Index {
 $index=@{}
 foreach($file in Get-ChildItem -LiteralPath $dir -Filter '*.rules3' -File|Sort-Object Name -Descending|Select-Object -First 4){
  try{
   $data=Read-Record $file.FullName
   if($data.schema -ne 1 -or $data.date -cne $file.BaseName -or !$data.rows.Count -or $data.rows.Count -gt 8000){continue}
   $dt=[datetime]::ParseExact($data.date,'yyyyMMdd-HHmmss-fff',$null)
   if($dt -gt (Get-Date) -or $dt -lt (Get-Date).AddDays(-30)){continue}
   foreach($rule in $data.rows){
    if($rule.id -cnotmatch '^CVE-\d{4}-\d{4,8}$' -or $rule.key -notmatch '^[\w.\\+-]+:[\w.\\+-]+$'){continue}
    if(!$index.ContainsKey($rule.key)){$index[$rule.key]=[Collections.Generic.List[object]]::new()}
    $index[$rule.key].Add($rule)
   }
   $script:sourceInfo="$($data.ids.Count) fiches, $($index.Count) couples éditeur-produit · $($dt.ToString('s')) · CVE.org $($data.cna)"
   break
  }catch{$index=@{}}
 }
 if($historyIndex){
  $wanted=[string[]]@($software.Values|ForEach-Object {$_.key}|Where-Object {$_ -and $_ -notlike 'local:*'}|Sort-Object -Unique)
  $cached=@{}
  foreach($key in $index.Keys){foreach($rule in $index[$key]){$cached["$key|$($rule.id)"]=$true}}
  foreach($rule in $historyIndex.Read($wanted)){
   if($cached.ContainsKey("$($rule.key)|$($rule.id)")){continue}
   if(!$index.ContainsKey($rule.key)){$index[$rule.key]=[Collections.Generic.List[object]]::new()}
   $index[$rule.key].Add($rule)
  }
  $script:sourceInfo+=" · "+$historyIndex.Summary
 }
 $delta=Read-Delta
 if($delta){
  $remove=@{};foreach($id in $delta.replaced){$remove[$id]=$true}
  foreach($key in @($index.Keys)){
   $keep=@($index[$key]|Where-Object {!$remove.ContainsKey($_.id)})
   if(!$keep.Count){$index.Remove($key)}else{$index[$key]=$keep}
  }
  $end=[datetime]::ParseExact($delta.until,'yyyyMMddHHmmss',[cultureinfo]::InvariantCulture)
  $script:sourceInfo+=" · NVD différentiel UTC $($end.ToString('s'))"
  if($end -ge [datetime]::UtcNow.AddDays(-7)){
   foreach($group in $delta.rows|Group-Object key){
    if($group.Name){$index[$group.Name]=@($index[$group.Name]|Where-Object {$_})+@($group.Group)}
   }
  }else{$script:sourceInfo+=' · obsolète, règles écartées'}
 }
 $index
}
$sourceInfo='Index NVD absent ou périmé · actualiser les référentiels'
$software=@{}
$index=@{}
function Compare-LocalFiles($item,$entry){
 if(!$item.key){return}
 $relative=@{'7-zip:7-zip'='7-Zip\7z.exe';'mozilla:firefox'='Mozilla Firefox\firefox.exe';'mozilla:thunderbird'='Mozilla Thunderbird\thunderbird.exe';'nodejs:node.js'='nodejs\node.exe';'videolan:vlc_media_player'='VideoLAN\VLC\vlc.exe';'teamviewer:teamviewer'='TeamViewer\TeamViewer.exe'}[[string]$item.key]
 if(!$relative){return}
 $rows=@()
 foreach($root in 'ProgramFiles','ProgramFilesX86'){
  try{
   $dir=[Environment]::GetFolderPath($root)
   if(!$dir -or $dir -notmatch '^[A-Za-z]:\\'){continue}
   $path=[IO.Path]::Combine($dir,$relative)
   $parent=[IO.Path]::GetDirectoryName($path)
   for($part=$parent;$part;$part=[IO.Path]::GetDirectoryName($part)){
    if([IO.Directory]::Exists($part) -and ([IO.File]::GetAttributes($part) -band 1024)){throw 'Lien'}
   }
   if(![IO.File]::Exists($path)){continue}
   if([IO.File]::GetAttributes($path) -band 1024){throw 'Lien'}
   $stream=[IO.File]::OpenRead($path)
   try{
    $pe=[ReviewIndex]::Machine($stream)
    $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($path)
    $fileVersion='{0}.{1}.{2}.{3}' -f $info.FileMajorPart,$info.FileMinorPart,$info.FileBuildPart,$info.FilePrivatePart
    $commercial=if($info.ProductVersion -match '^\d+(\.\d+){1,3}$'){$info.ProductVersion}else{'?'}
    $sign=if([Trust]::Offline($path) -eq 0){'signature valide hors ligne'}else{'signature non établie'}
    if(![ReviewIndex]::Matches($item.version,$fileVersion,$item.arch,$pe) -or ($commercial -ne '?' -and ![ReviewIndex]::Matches($item.version,$commercial,$item.arch,$pe))){$item.disputed=$true}
    $rows+="$root\$relative · PE $pe · fichier $fileVersion · produit $commercial · $sign"
    if($pe){$rcBoard.Embedded($parent,$pe,$item.key)}
   }finally{$stream.Dispose()}
  }catch{$item.disputed=$true;$rows+='Lecture incomplète'}
 }
 if(!$rows){$item.disputed=$true;$rows+='Fichier absent du dossier usuel, entrée résiduelle possible ou emplacement personnalisé'}
 $msi=if($entry.GetValue('WindowsInstaller',0,'DoNotExpandEnvironmentNames') -eq 1 -and $entry.PSChildName -match '^\{[a-f0-9-]{36}\}$'){'MSI déclaré'}else{'registre'}
 $item.disk=" · $msi · "+($rows -join ' / ')+' · utilisation non établie'
 if($item.disputed){$rcBoard.Add('',4,$item.label,$item.disk,'Présence ou concordance à vérifier','Non renseignée','Inconnue','Vérifier le chemin et la version auprès du fournisseur')}
}
function Add-Software($n,$v,$publisher,$line,$channel='Registre',$regEntry=$null){
 $name=Normalize-Label $n
 $pub=Normalize-Label $publisher
 if(!$name){$name='Libellé masqué'}
 $arch=if($name -match '\b(arm64|aarch64)\b'){'arm64'}elseif($name -match '\b(x64|64-bit)\b'){'x64'}elseif($name -match '\b(x86|32-bit)\b'){'x86'}else{''}
 $edition=if($name -match ' (Host|Full Client)$'){$Matches[1]}else{''}
 $key=Get-Identity $name $pub
 $originalArch=$arch
 $proof=Get-VerifiedInstall $name $pub $v
 if($proof){$key=$proof[0];$arch=$proof[2]}
 $packageVersion=if($proof -and $key -eq 'python:python'){$proof[1]}else{$v}
 $cross=Compare-Package $key $channel $name $packageVersion
 if($cross -eq 'Conflit de version Visual C++'){
  $key='local:vc-runtime'
  $cross='Versions Visual C++ divergentes · comparaison NVD suspendue'
 }
 if($proof){$channel+=" · "+$proof[3]}
 if($cross){$channel+=" · $cross"}
 $initialKey=$key
 if($name -match '^Python (\d+\.\d+\.\d+) \((32|64)-bit\)$' -and $key -eq 'python:python'){$v=$Matches[1]}
 $label=if($name -match '^Microsoft (Windows Desktop Runtime|\.NET Runtime) - (\d+\.\d+\.\d+) \(x64\)$' -and $pub -eq 'Microsoft Corporation'){$v=$Matches[2];$name}else{"$name · $v"}
 $identity=Fingerprint "$pub|$label|$originalArch|$edition"
 if($proof){
  $v=$proof[1]
  if($key -eq 'python:python'){$label="$name · $arch"}elseif($label.EndsWith(" · ?")){$label="$name · $v"}
 }
 $token=Fingerprint "$identity|$key"
 $decision=if($identityReviews){$identityReviews[$token]}else{''}
 $confidence=if($key){'Probable'}elseif($name -match '^(Python|Firefox|7-Zip|Google Chrome|Node\.js|RustDesk|Microsoft Edge|Java|VLC|OpenSSH|WinRAR)( |$)'){'Ambiguë'}else{'Inconnue'}
 if($proof){$confidence='Fichiers signés recoupés'}
 if($decision -eq 'Refusée'){$confidence='Ambiguë';$key=$null}
 if($key -and $decision -eq 'Validée'){$confidence='Validée localement'}
 if($cross -like 'Conflit*'){$confidence='Ambiguë';$key=$null}
 if(!$script:software.ContainsKey($identity)){
  $script:software[$identity]=[pscustomobject]@{disk="";disputed=$false;parent=$null;name=$name;label=$label;channel=$channel;confidence=$confidence;token=$token;proposed=$initialKey;publisher=$pub;version=$v;key=$key;arch=$arch;edition=$edition;lines=@();count=0}
 }
 if(!$key){$script:software[$identity].label=$line;$script:software[$identity].publisher=''}
 $item=$script:software[$identity]
 if($cross -like 'Conflit*'){$item.key=$null;$item.confidence='Ambiguë';$item.channel=$channel}
 if($regEntry -and $rcBoard -and !$item.disk){Compare-LocalFiles $item $regEntry}
 $item.lines+=$line;$item.count++
}
function Show-Coverage {
 Set-ParentLinks $software.Values
 Connect-Bundles $software.Values
 $linked=@($software.Values|Where-Object {$_.parent -and $_.channel -notlike '*Installer vérifiée*'}|ForEach-Object {"$($_.label) → $($_.parent) · même éditeur, famille, version et architecture"})
 if($linked.Count){Note 'Parents probables · sans héritage automatique' $linked}
 $script:cases=[Collections.Generic.List[object]]::new()
 $potentials=0;$excluded=0;$pending=[Collections.Generic.List[string]]::new()
 $identified=0;$catalogued=0;$assessed=0;$generic=0;$entries=0;$details=[Collections.Generic.List[string]]::new();$lines=@();$entire=0;$reviewRows=@();$ambiguity=0;$exactCpe=0;$purls=0;$specific=0;$manual=0
 $reported=@{}
 foreach($a in $matchesLocal){if($a[9] -in 'Potentielle','Confirmée par version'){$reported[$a[8]]=$true}}
 $github=@{};$osv=@{}
 foreach($feed in 'GitHub','OSV'){
  $catalog=Read-Catalog $feed
  foreach($id in $catalog.ids){if($id){if($feed -eq 'GitHub'){$github[$id]=$true}else{$osv[$id]=$true}}}
 }
 foreach($app in $software.Values|Sort-Object name){
  $entries+=$app.count
  $known=[bool]$app.key
  if($app.confidence -eq 'Ambiguë'){$ambiguity++}
  if($app.confidence -eq 'Validée localement'){$manual++}
  if($app.proposed){$reviewRows+="$($app.token) · $($app.label) · $($app.proposed) · $($app.confidence)"}
  $dictionary=if($known -and $historyIndex -and $app.key -notlike 'local:*'){$historyIndex.FindCpe($app.key,$app.version)}else{'sans attestation'}
  if($dictionary -like 'cpe:2.3:*'){$exactCpe++}
  if($known){$identified++}
  $old=$app.confidence -ne 'Ambiguë' -and @($app.lines|Where-Object {$covered.ContainsKey($_)}).Count -gt 0
  $unresolved=0;$matchesFound=0;$outside=0
  $isVc=$app.key -eq 'microsoft:visual_c\+\+_redistributable'
  $vcRank=0;$separateAlerts=0
  $valid=$false;$available=$known -and $index.ContainsKey($app.key)
  if($available){
   $catalogued++
   $grouped=@{};$previous=@{};$evidence=@{}
   $reviewFamily=$app.key -in '7-zip:7-zip','ffmpeg:ffmpeg'
   foreach($rule in $index[$app.key]){
    if($rule.GetType().FullName -eq 'HistoryIndex+Rule'){$verdict=$rule.Verdict($app.version,$app.arch,$app.edition)}
    else{$verdict=Test-Range $app.version $rule $app.arch $app.edition}
    $rank=switch($verdict){'Dans la plage'{3}'Inconnu'{2}'Hors plage'{1}default{2}}
    $id=$rule.id
    if($reviewFamily){
     $before=if($rule.GetType().FullName -eq 'HistoryIndex+Rule'){$rule.Initial($app.version,$app.arch,$app.edition)}else{$verdict}
     $prior=switch($before){'Dans la plage'{3}'Inconnu'{2}default{1}}
     if($prior -gt $previous[$id]){$previous[$id]=$prior}
     $proofText="exact $($rule.exact) · min $($rule.lo) inclus $($rule.loEq) · max $($rule.hi) inclus $($rule.hiEq) · condition $($rule.conditional)"
     if(!$evidence[$id]){$evidence[$id]=[Collections.Generic.List[string]]::new()}
     $evidence[$id].Add($proofText)
    }
    if(!$grouped.ContainsKey($id) -or $rank -gt $grouped[$id].rank){$grouped[$id]=@{rank=$rank;rule=$rule}}
   }
   $level=2;$kevCount=0
   foreach($id in $grouped.Keys|Sort-Object){
    $result=$grouped[$id];$rule=$result.rule
    if($reviewFamily -and $previous[$id] -eq 2){
     $reason=if($result.rank -eq 2){'Contexte non établi, conserver pour revue'}elseif($id -eq 'CVE-2025-11001'){'Journal 7-Zip, correction 25.00'}elseif($result.rank -eq 1){'Version hors de toutes les branches locales'}else{'Piste à confirmer'}
     $script:cases.Add([pscustomobject]@{Produit=$app.name;Version=$app.version;CVE=$id;Avant='Indéterminée';Apres=$reason;Branches=($evidence[$id] -join ' / ')})
    }
    if($isVc -and $id -eq 'CVE-2024-43590'){$vcRank=$result.rank}
    $product="$($app.label) · $($app.arch)"
    $ruleProof="NVD · $($app.key) · version $($app.version) · $($app.confidence) $($app.disk) · exact $($rule.exact) · min $($rule.lo) inclus $($rule.loEq) · max $($rule.hi) inclus $($rule.hiEq)"
    $custom=$isVc -and $id -eq 'CVE-2024-43590'
    if($result.rank -eq 2 -or ($result.rank -eq 1 -and $app.disputed)){
     if($rcBoard -and !$custom){$rcBoard.Add($id,4,$product,$ruleProof,'Contexte, version ou architecture indéterminé','Non renseignée','Inconnue','Vérifier le bulletin et les dépendances')}
     $unresolved++;continue
    }
    $valid=$true
    if($result.rank -eq 1){
     if($rcBoard -and !$custom){$rcBoard.Add($id,2,$product,$ruleProof,'Version ou plateforme déclarée hors des branches locales. Autres copies non évaluées','Non renseignée','Inconnue','Vérifier les copies non inventoriées')}
     $outside++;continue
    }
    $epss=$null
    $clues='NVD';$status='Potentielle';$fix='non déterminée'
    $lo=if($rule.lo){$rule.lo}else{'—'}
    $hi=if($rule.hi){$rule.hi}else{'—'}
    $range=if($rule.exact -ne '*'){"exact $($rule.exact)"}else{$l=if($rule.loEq){'['}else{']'};$h=if($rule.hiEq){']'}else{'['};"$l$lo ; $hi$h"}
    if($historyIndex){
     $epss=$historyIndex.Hint('epss42',$id)
     if($epss){$clues+=" · EPSS $epss"}
     if($app.key -eq '7-zip:7-zip'){
      $seven=$historyIndex.Hint('seven42',$id)
      if($seven){
       $fix="journal 7-Zip "+$seven.Split('|')[0]
       if(!$app.disputed -and $seven.EndsWith('|x86') -and $app.arch -eq 'x64'){$status='Non applicable · restriction 32 bits du bulletin'}
      }
     }
     if($app.key -eq 'python:python'){
      $psf=$historyIndex.Hint('psf421',$id)
      if($psf){
       $clues+=' · '+$psf.Split('|')[0]
       if($app.version -match '^3\.12\.' -and $psf.Split('|')[1]){$fix='ticket cité dans le journal '+$psf.Split('|')[1]+' · vérifier le rétroportage'}
      }
     }
    }
    if($github.ContainsKey($id)){$clues+=' · GitHub'}
    if($osv.ContainsKey($id)){$clues+=' · OSV'}
    if($rule.vector){$clues+=" · vecteur $($rule.vector) · privilèges $($rule.privileges)"}
    if($status -eq 'Potentielle'){
     if(!$custom -and !$reported.ContainsKey($id)){$separateAlerts++;$reported[$id]=$true}
     $matchesFound++;$potentials++
     if($epss -and $epss -match '^(\d+)' -and [int]$Matches[1] -ge 10 -and $rule.privileges -eq 'NONE'){$level=1;$clues+=' · revue prioritaire, exposition locale inconnue'}
     if($kevIds.ContainsKey($id)){$kevCount++;$clues+=' · CISA KEV';$level=1}
    }else{$excluded++;$outside++}
    if($rcBoard -and !$custom){
     $kind=if($status -eq 'Potentielle'){1}else{2}
     $reason=if($kind -eq 1){'Plage compatible, exposition non démontrée'}else{$status}
     $rcBoard.Add($id,$kind,$product,"$ruleProof · $clues",$reason,'Non renseignée',$fix,'Vérifier le bulletin éditeur et les rétroportages')
    }
    if($details.Count -lt 600){$details.Add("$($app.label) · $id · $status · $range · $clues · correctif $fix · https://nvd.nist.gov/vuln/detail/$id")}
   }
   if($valid){foreach($line in $app.lines){$script:covered[$line]=$true}}
   if($separateAlerts){
    Risk $level "À confirmer · $($app.name) · $($app.version)" "$separateAlerts nouvelles pistes CVE · détails et autres versions dans Vulnérabilités" 'Exposition locale et compilation à vérifier' 'Vérifier la branche et les rétroportages avec le fournisseur' 'Régression possible' 'Conserver les versions et les dépendances' 'Restaurer la version validée'
   }
  }
  if($isVc -and $rcBoard){
   # Published installer interval only. Never compare a DLL against a package bound.
   $v=Parse-Numeric $app.version
   if($v){
    $embedded=if($v -ge [version]'10.0.0.0' -and $v -lt [version]'14.40.33816.0'){3}else{1}
    $origin=if($vcRank){'Microsoft et NVD local'}else{'Microsoft · fiche embarquée'}
    if(!$vcRank){$vcRank=$embedded;if($embedded -eq 3){$potentials++;$matchesFound++};$old=$true;foreach($line in $app.lines){$script:covered[$line]=$true}}
    $rcBoard.Visual($app.arch,$app.version,$vcRank,$origin)
    if($vcRank -eq 3 -and $embedded -eq 3){
     Risk 2 'À confirmer · Visual C++ · CVE-2024-43590' 'Installateur · une ou plusieurs entrées dans la plage publiée' 'Exposition locale non établie' 'Examiner les preuves par architecture dans Vulnérabilités' 'Dépendances applicatives' 'Recenser les applications dépendantes' 'Conserver les paquets validés'
    }
   }
  }
  if($valid){$generic++}
  $state=if($valid -and !$unresolved){$assessed++;$entire++;'Évalué sur toutes les plages NVD locales'}elseif($old -or $valid){$assessed++;'Évaluation partielle'}elseif($app.key -like 'local:*'){'Composant identifié · dépendance sans règle dédiée'}elseif(!(Parse-Numeric $app.version)){'Version inexploitable'}elseif($available){'Architecture, édition ou conditions non vérifiées'}elseif($known){'Identifié sans plage exploitable'}else{'Produit ou éditeur non reconnu'}
  if(!$valid -and !$old){
   $next=if($app.confidence -eq 'Ambiguë'){'Lever le conflit de paquet ou de version avant association'}elseif(!$known){'Vérifier éditeur, signature et métadonnées du fichier'}elseif($app.key -like 'local:*'){'Rechercher le paquet parent et sa nomenclature de composants'}elseif(!(Parse-Numeric $app.version)){'Obtenir la version de produit signée ou la révision du paquet'}elseif(!$available){'Vérifier la fraîcheur des sources et le bulletin du fournisseur'}else{'Confirmer architecture, édition, dépendances et correctifs rétroportés'}
   if($app.parent){$next="Parent $($app.parent) · vérifier la portée du bulletin composant par composant"}
   if(!$available -and $known){
    $source=switch -Regex ($app.key){
     '^local:vc-runtime$' {'Contrôler le redistribuable, son architecture et la révision MSI. Une mise à jour du paquet ne prouve pas la correction de chaque DLL embarquée.'}
     '^local:dotnet-component$' {'Comparer le composant à la version du runtime signé et au bulletin .NET correspondant.'}
     '^local:python-' {'Vérifier la version de Python PSF. Le lanceur et les bibliothèques peuvent suivre des cycles différents.'}
     '^local:nvidia-' {'Distinguer le composant NVIDIA du pilote actif et de son paquet applicatif.'}
     '^local:amd-' {'Vérifier la référence du pilote et le bulletin AMD du composant concerné.'}
     '^local:realtek-' {'Vérifier la version du pilote actif et le bulletin du constructeur du matériel.'}
     '^amd:' {'Bulletins AMD · vérifier plateforme et identifiant pilote'}
     '^intel:' {'Intel Security Center · vérifier la version du pilote actif'}
     '^nvidia:' {'Bulletins NVIDIA · distinguer application, conteneurs et pilote'}
     '^microsoft:edge_webview2_runtime' {'MSRC · vérifier explicitement WebView2 et son canal'}
     '^google:earth_pro' {'Notes Google Earth Pro et CVE CNA · distinguer Chromium embarqué'}
     '^obsproject:' {'Avis GitHub du projet OBS Studio et modules intégrés'}
     '^(epicgames|electronic_arts|ubisoft|blizzard):' {'Bulletins éditeur et CNA · ne pas confondre service, jeu et lanceur'}
    }
    if($source){$next+=" · $source"}
   }
   if($rcBoard){$rcBoard.Add('',3,$app.label,"$($app.channel) · $($app.confidence) · $($app.token)",$state,'Non évaluée','Inconnue',$next)}
   $pending.Add("$($app.label) · $state · $next")
  }
  $locator=if($known -and $app.key -notlike 'local:*' -and (Parse-Numeric $app.version)){"pkg:generic/$([uri]::EscapeDataString($app.key.Split(':')[0]))/$([uri]::EscapeDataString($app.key.Split(':')[1].Replace('\','')))@$($app.version)"}else{''}
  if($app.key -eq 'microsoft:.net' -and $app.arch -eq 'x64' -and (Parse-Numeric $app.version)){
   $package=if($app.name -like 'Microsoft Windows Desktop Runtime*'){'Microsoft.WindowsDesktop.App.Runtime.win-x64'}else{'Microsoft.NETCore.App.Runtime.win-x64'}
   $locator="pkg:nuget/$package@$($app.version)";$specific++
  }
  if($locator){$purls++}
  $app|Add-Member -Force NoteProperty assessment $state
  $app|Add-Member -Force NoteProperty direct ([bool]($valid -or $old))
  $app|Add-Member -Force NoteProperty unresolved $unresolved
  $lines+="$state · $($app.confidence) · $($app.channel) · $dictionary · $($app.label) · version évaluée $($app.version) · $($app.publisher) · $($app.arch) $($app.edition) · $($app.key) $locator · plages compatibles $matchesFound, hors plage $outside, indéterminées $unresolved"
 }
 $total=$software.Count
 if($script:cases.Count){Note 'Réexamen des conditions NVD' @($script:cases|ForEach-Object {"$($_.Produit) $($_.Version) · $($_.CVE) · $($_.Apres) · $($_.Branches)"})}
 Note 'Portée directe et héritée' @("$assessed produits directement évalués · 0 par héritage seul · $($linked.Count) liens probables. Un bundle concordant ne prouve pas l’applicabilité de son bulletin à chaque composant.")
 if($pending.Count){Note 'Non évalués · démarches de vérification' ($pending.ToArray())}
 if($rcBoard){
  $potentials=@($rcBoard.List()|Where-Object {$_.Id -and $_.Status -eq 1}|ForEach-Object {$_.Id}|Sort-Object -Unique).Count
 }
 $script:potentialCount=$potentials;$script:identityCount=$identified;$script:catalogCount=$catalogued;$script:evaluationCount=$assessed;$script:productCount=$total
 Note 'Couverture des produits' @("$entries inscriptions · $total produits et versions distincts · $identified identifiés · $catalogued avec fiche CPE dans l’index · $generic évalués par plage NVD simple · $assessed évalués au moins partiellement toutes sources confondues · $entire évalués sur toutes les plages NVD locales · $($total-$assessed) non évalués",$sourceInfo,'Les vérifications historiques et les plages ne garantissent pas la sécurité du produit. Une condition non comprise reste indéterminée.')
 if($total){
  $identRate=[Math]::Round(100*$identified/$total,2)
  $nvdRate=[Math]::Round(100*$generic/$total,2)
  $confirmation=if($potentials){"0 / $potentials · aucune confirmation indépendante"}else{"Sans objet"}
  Note 'Bilan de qualification CVE' @("Identification déclarative $identRate % · comparaison effective NVD $nvdRate % · confirmations $confirmation","$excluded correspondances exclues par contrainte du bulletin · les autres incertitudes restent ouvertes. Un correctif rétroporté exige une preuve propre au paquet.")
  if($historyIndex){Note 'Sources complémentaires' @($historyIndex.Freshness())}
 }
 Note 'Qualité des identités' @("$total distincts · $identified couples reconnus · $manual validés localement · $ambiguity ambigus · $($total-$identified-$ambiguity) inconnus","$exactCpe versions CPE exactes · $purls PURL générés dont $specific spécifiques à un écosystème · les PURL génériques ne certifient pas un paquet")
 if($reviewRows.Count){Note 'Identités proposées' $reviewRows}
 if($lines.Count){Note 'Produits · couverture par version' $lines}
 if($details.Count){Note 'Plages NVD · 600 premières qualifications' ($details.ToArray())}
}





function Read-Delta {
 foreach($file in Get-ChildItem -LiteralPath $dir -File -Filter '*.delta36'|Sort-Object Name -Descending|Select-Object -First 5){
  try{
   $db=Read-Record $file.FullName
   if($db.schema -ne 36 -or $db.date -cne $file.BaseName -or $db.rows.Count -gt 14000){continue}
   $end=[datetime]::ParseExact($db.until,'yyyyMMddHHmmss',[cultureinfo]::InvariantCulture)
   if($end -gt [datetime]::UtcNow){continue}
   return $db
  }catch{}
 }
}
function Sync-Delta {
 $old=Read-Delta
 $now=[datetime]::UtcNow.AddMinutes(-5)
 $begin=$now.AddDays(-1)
 if($old){$begin=[datetime]::ParseExact($old.until,'yyyyMMddHHmmss',[cultureinfo]::InvariantCulture).AddMinutes(-2)}
 $until=if($begin.AddDays(1) -lt $now){$begin.AddDays(1)}else{$now}
 if($until -le $begin){throw 'Horloge'}
 $script:since=$null
 $offset=0;$seen=@{};$fresh=[Collections.Generic.List[object]]::new()
 do{
  if($reportStage){$reportStage.Invoke("NVD · $offset fiches traitées")}
  if($offset){Start-Sleep -Seconds 6}
  $doc=Public-Json Delta
  if($doc.startIndex -ne $offset -or $null -eq $doc.totalResults -or $doc.totalResults -gt 2000 -or $doc.totalResults -lt 0 -or $null -eq $doc.vulnerabilities){throw 'Pagination'}
  if(!$offset){$total=$doc.totalResults}
  if($total -ne $doc.totalResults -or $doc.vulnerabilities.Count -ne [Math]::Min(100,[int]($total-$offset))){throw 'Lot incomplet'}
  foreach($v in $doc.vulnerabilities){
   $id=$v.cve.id
   if($id -cnotmatch '^CVE-[0-9]{4}-[0-9]{4,8}$' -or $seen.ContainsKey($id)){throw 'Identifiant'}
   $seen[$id]=$true
  }
  foreach($row in Convert-Nvd $doc){
   if($row.key -match '^(ffmpeg|google|microsoft|mozilla|7-zip|tailscale|python|nodejs|videolan|teamviewer|notepad-plus-plus|malwarebytes|docker|wireshark|gitforwindows|brave|adobe|rarlab|oracle|anydesk|zoom|openssl|winrar|putty|jetbrains|rustdesk|filezilla):' -and $row.key.Length -le 128){$fresh.Add($row)}
  }
  $offset+=$doc.vulnerabilities.Count
 }while($offset -lt $total)
 if($seen.Count -ne $total){throw 'Incomplet'}
 if($old){foreach($row in $old.rows){if(!$seen.ContainsKey($row.id)){$fresh.Add($row)}}}
 $tomb=@($seen.Keys)
 if($old){$tomb+=@($old.replaced|Where-Object {!$seen.ContainsKey($_)})}
 $stamp=Time-Id
 $obj=@{schema=36;date=$stamp;until=$until.ToString('yyyyMMddHHmmss');rows=$fresh.ToArray();replaced=$tomb}
 if($fresh.Count -gt 14000 -or ([Text.Encoding]::UTF8.GetByteCount(($obj|ConvertTo-Json -Compress -Depth 10))) -gt 4MB){throw 'Capacité'}
 Write-Record "$dir\$stamp.delta36" $obj
 if((Read-Delta).date -ne $stamp){throw 'Relecture'}
 "NVD différentiel validé · $total fiches reçues · $($fresh.Count) règles locales · borne UTC $($obj.until)"
}
