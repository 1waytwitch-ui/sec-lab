function Get-RemotePatch($name,$ver,$publisher,$scope){
 if($scope -cne 'HKLM:\SOFTWARE' -or $name -cne 'Tailscale' -or $publisher -cne 'Tailscale Inc.' -or $ver -cnotmatch '^1\.\d{1,4}\.\d{1,4}$'){return}
 $path=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Tailscale\tailscale.exe'
 try{
  Assert-Local $path
  $v=(Get-Item -LiteralPath $path).VersionInfo
  if($v.CompanyName -cne $publisher -or $v.OriginalFilename -ine 'tailscale.exe' -or $v.ProductName -cne $name -or ($v.ProductVersion -split '-')[0] -cne $ver){return}
  $proof="Tailscale Windows $ver · CVE-2022-41924 · correction 1.32.3 · https://tailscale.com/security-bulletins#ts-2022-004"
  if($rcBoard){
   $kind=if([version]$ver -lt [version]'1.32.3'){1}else{2}
   $rcBoard.Add('CVE-2022-41924',$kind,"Tailscale $ver",$proof,'Version du fichier comparée au seuil publié','Non renseignée','1.32.3','Recouper avec le bulletin de la branche')
  }
  if([version]$ver -lt [version]'1.32.3'){
   Risk 0 'Tailscale · CVE-2022-41924' $proof 'Client hors seuil' 'Faire examiner une migration en environnement isolé' 'Perte de connexion' 'Accès indépendant' 'Rétablir la version homologuée'
   "$proof · concerné par version"
  }else{"$proof · seuil atteint"}
 }catch{return}
}
