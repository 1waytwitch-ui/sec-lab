using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Web.Script.Serialization;

public static class Dependencies {
 public class Config {public Options runtimeOptions {get;set;}}
 public class Options {public Framework framework {get;set;} public Framework[] frameworks {get;set;} public Framework[] includedFrameworks {get;set;} public string rollForward {get;set;}}
 public class Framework {public string name {get;set;} public string version {get;set;}}
 static readonly Regex excluded=new Regex(@"(?i)(^|\\)(\.|[$]|users\\[^\\]+\\AppData|AppData|ProgramData|Windows(?:\\|$)|System Volume Information|profiles?|cookies|user data|Brave|Google\\Chrome|Chromium|Mozilla|Microsoft\\Edge|Tailscale|Farm[ _-]?Planner|.*wallet|bitcoin|metamask|ledger|trezor|exodus|electrum|keys|secrets|credentials|keystore|TeamViewer|ssh|OneDrive|password|vault|seed|tor browser|cache|sessions?|Opera|Vivaldi|node_modules|packages\\Microsoft|WindowsApps|SEC-LAB-Data)",RegexOptions.CultureInvariant);
 static readonly Regex number=new Regex(@"^\d{1,5}\.\d{1,5}\.\d{1,6}$");
 static readonly Regex product=new Regex(@"^[\p{L}0-9._ -]{1,70}$");
 static readonly string[] types={"Microsoft.NETCore.App","Microsoft.WindowsDesktop.App","Microsoft.AspNetCore.App"};
 static string PublicName(string p){
  string n=Path.GetFileName(p);return product.IsMatch(n)&&!Regex.IsMatch(n,@"[0-9A-Za-z]{30,}")?n:"Application masquée";
 }
 static string[] Installed(string type){
  string p=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"dotnet","shared",type);
  Store.Check(p);
  if(!Directory.Exists(p))return new string[0];
  return Directory.EnumerateDirectories(p).Where(x=>(File.GetAttributes(x)&FileAttributes.ReparsePoint)==0).Select(Path.GetFileName).Where(x=>number.IsMatch(x)).Take(128).ToArray();
 }
 static void Describe(string path,List<string> lines,Dictionary<string,string[]> installed){
  Store.Check(path);
  using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
   if(f.Length<2||f.Length>131072)throw new InvalidDataException();
   string raw=new StreamReader(f,new UTF8Encoding(false,true)).ReadToEnd();
   var cfg=new JavaScriptSerializer{MaxJsonLength=131072,RecursionLimit=12}.Deserialize<Config>(raw);
   var o=cfg.runtimeOptions;
   if(o==null)throw new InvalidDataException();
   var req=new List<Framework>(o.frameworks??new Framework[0]);
   if(o.framework!=null)req.Add(o.framework);
   string label=PublicName(path.Substring(0,path.Length-".runtimeconfig.json".Length));
   if(o.includedFrameworks!=null)lines.Add(label+" · runtime inclus déclaré, vérifier le déploiement autonome");
   if(req.Count==0&&o.includedFrameworks==null)throw new InvalidDataException();
   if(req.Count>16)throw new InvalidDataException();
   foreach(var dep in req){
    if(dep==null||!types.Contains(dep.name)||dep.version==null||!number.IsMatch(dep.version))throw new InvalidDataException();
    var version=new Version(dep.version);
    var candidates=installed[dep.name].Where(x=>{var v=new Version(x);return v.Major==version.Major&&v.Minor==version.Minor&&v>=version;}).ToArray();
    string mode=new[]{"Disable","LatestPatch","Minor","LatestMinor","Major","LatestMajor"}.Contains(o.rollForward)?o.rollForward:"non précisé";
    lines.Add(label+" · "+dep.name+" "+dep.version+" · rollForward "+mode+" · "+(candidates.Length==0?"branche x64 non retrouvée, risque de panne":"candidats x64 "+String.Join(", ",candidates))+" · résolution réelle non vérifiée");
   }
  }
 }
 public class BrowserPackage {
  public int manifest_version {get;set;}
  public object[] permissions {get;set;}
  public string[] host_permissions {get;set;}
 }
 public static string ScanExtensions(string folder){
  Store.Check(folder);
  if(!String.Equals(Path.GetFileName(folder),"Extensions",StringComparison.OrdinalIgnoreCase)||!Directory.Exists(folder))throw new IOException();
  var drive=new DriveInfo(Path.GetPathRoot(folder));if(drive.DriveType!=DriveType.Fixed)throw new IOException();
  int examined=0,errors=0;var rows=new List<string>();
  foreach(var ext in Directory.EnumerateDirectories(folder).Take(300)){
   if(!Regex.IsMatch(Path.GetFileName(ext),@"^[a-p]{32}$"))continue;
   try{
    Store.Check(ext);
    foreach(var dir in Directory.EnumerateDirectories(ext).Take(8)){
     if(!Regex.IsMatch(Path.GetFileName(dir),@"^[0-9._]{1,48}$"))continue;
     string path=Path.Combine(dir,"manifest.json");Store.Check(path);
     using(var f=File.OpenRead(path)){
      if(f.Length>262144)throw new IOException();
      var raw=new StreamReader(f,Encoding.UTF8).ReadToEnd();
      var m=new JavaScriptSerializer{MaxJsonLength=262144,RecursionLimit=20}.Deserialize<BrowserPackage>(raw);
      if(m.manifest_version!=2&&m.manifest_version!=3)throw new InvalidDataException();
      var grants=(m.permissions??new object[0]).OfType<string>().Concat(m.host_permissions??new string[0]).ToList();
      var notable=new[]{"tabs","history","downloads","webRequest","proxy","nativeMessaging","<all_urls>","*://*/*","scripting","management","cookies"}.Where(grants.Contains);
      examined++;
      rows.Add("Manifeste "+examined+" · version "+m.manifest_version+" · "+grants.Count+" déclarations · "+String.Join(", ",notable));
     }
    }
   }catch{errors++;}
  }
  return "Manifestes Chromium · "+examined+" lisibles · "+errors+" erreurs · plafond 300 dossiers, huit versions chacun. Les permissions déclarées ne prouvent pas leur usage. Aucun contenu de navigation lu.\n"+String.Join("\n",rows);
 }
 public static string Scan(string folder){
  Store.Check(folder);
  if(excluded.IsMatch(folder)||!Directory.Exists(folder))throw new InvalidDataException("Dossier exclu");
  var drive=new DriveInfo(Path.GetPathRoot(folder));
  if(drive.DriveType!=DriveType.Fixed&&drive.DriveType!=DriveType.Removable)throw new IOException();
  var installed=types.ToDictionary(t=>t,Installed);
  var lines=new List<string>();
  foreach(var pair in installed)lines.Add(pair.Key+" · dossiers x64 "+(pair.Value.Length==0?"non visibles":String.Join(", ",pair.Value))+(pair.Value.Length>1?" · côte à côte":""));
  int skipped=0,errors=0,examined=0,configs=0,dirs=0;
  var pending=new Stack<string>();pending.Push(folder);
  var timer=Stopwatch.StartNew();
  bool capped=false;
  while(pending.Count>0&&!capped){
   string dir=pending.Pop();
   try{
    Store.Check(dir);dirs++;
    foreach(string p in Directory.EnumerateFileSystemEntries(dir)){
     if(++examined>120000||timer.Elapsed.TotalSeconds>45||lines.Count>=500){capped=true;break;}
     if(excluded.IsMatch(p)||Path.GetFileName(p).Equals("Users",StringComparison.OrdinalIgnoreCase)){skipped++;continue;}
     try{
      var attr=File.GetAttributes(p);
      if((attr&(FileAttributes.ReparsePoint|FileAttributes.System|FileAttributes.Hidden|FileAttributes.Offline))!=0){skipped++;continue;}
      if((attr&FileAttributes.Directory)!=0){pending.Push(p);continue;}
      string name=Path.GetFileName(p).ToLowerInvariant();
      if(name.EndsWith(".exe",StringComparison.Ordinal)&&new FileInfo(p).Length<256L*1024*1024){
       Store.Check(p);
       var meta=FileVersionInfo.GetVersionInfo(p);
       if(!String.IsNullOrEmpty(meta.ProductName)&&product.IsMatch(meta.ProductName)&&!String.IsNullOrEmpty(meta.CompanyName)&&product.IsMatch(meta.CompanyName)){
        var signature=Trust.Offline(p)==0?"signature acceptée hors ligne":"signature non vérifiée";
        lines.Add("Portable possible · "+meta.ProductName+" · "+meta.CompanyName+" · "+meta.FileMajorPart+"."+meta.FileMinorPart+"."+meta.FileBuildPart+" · "+signature+" · hors dénominateur registre");
       }
      }
      if(name.EndsWith(".runtimeconfig.json",StringComparison.Ordinal)){Describe(p,lines,installed);configs++;continue;}
      string type=name=="package.json"?"Node.js":name=="pyvenv.cfg"||name=="pyproject.toml"?"Python":name=="pom.xml"||name=="build.gradle"||name.EndsWith(".jar")?"Java":name=="composer.json"?"PHP":name=="go.mod"?"Go":null;
      if(type!=null)lines.Add(PublicName(dir)+" · indice "+type+" · dépendance et version à confirmer");
      if(new[]{"node.exe","python.exe","java.exe","dotnet.exe"}.Contains(name)){
       Store.Check(p);var info=FileVersionInfo.GetVersionInfo(p);
       lines.Add(PublicName(dir)+" · fichier "+name+" "+info.FileMajorPart+"."+info.FileMinorPart+"."+info.FileBuildPart+" · présence uniquement");
      }
     }catch{errors++;}
    }
   }catch{errors++;}
  }
  return DateTime.Now.ToString("s")+" · "+dirs+" dossiers · "+configs+" configurations .NET lues · "+skipped+" exclusions · "+errors+" erreurs"+(capped?" · limite atteinte":"")+
   "\nPérimètre partiel. Une suppression peut empêcher le démarrage ou les mises à jour. Conserver les runtimes tant que les dépendances restent incertaines.\n"+String.Join("\n",lines);
 }
 public static string Plan=@"Exemple Windows PowerShell à examiner ligne par ligne. Aucune commande exécutée par SEC LAB. Ne tester que dans une copie isolée et avec un programme de confiance fermé. Pour DS4Windows, vérifier les profils, les périphériques et la reconnexion avant de conclure.
$ErrorActionPreference = 'Stop'
$app = Get-Item -LiteralPath (Read-Host 'Chemin complet du programme de test')
if ($app.Extension -ne '.exe' -or ($app.Attributes -band 1024)) { throw 'Programme refusé' }
$cfg = [IO.Path]::ChangeExtension($app.FullName,'runtimeconfig.json')
if ((Get-Item -LiteralPath $cfg).Attributes -band 1024) { throw 'Lien' }
$dest = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
Copy-Item -LiteralPath $cfg -Destination $dest -WhatIf
# Après vérification du chemin, sauvegarde exclusive et contrôle
[IO.File]::Copy($cfg,$dest,$false)
if ((Get-FileHash $cfg).Hash -ne (Get-FileHash $dest).Hash) { throw 'Sauvegarde' }
Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'dotnet\shared') -Directory | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Directory }
# Simulation du test sans lancement
Start-Process -FilePath $app.FullName -WorkingDirectory $app.DirectoryName -WhatIf
# Après accord distinct, essai limité au processus enfant
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = $app.FullName
$info.WorkingDirectory = $app.DirectoryName
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.EnvironmentVariables['DOTNET_ROLL_FORWARD'] = 'Major'
# Décommenter uniquement pour un essai volontaire
# $process = [Diagnostics.Process]::Start($info)
# $process.Modules | Where-Object ModuleName -eq 'coreclr.dll' | Select-Object FileVersionInfo
# Fermer normalement le programme. Relancer sans cette option pour revenir au comportement initial.
# Aucun fichier ne doit changer. En cas de divergence, arrêter et comparer avant toute restauration.
(Get-FileHash $cfg).Hash -eq (Get-FileHash $dest).Hash
# Si le runtime initial a déjà été retiré, le retour peut exiger sa réinstallation signée en environnement isolé. Ne jamais effacer manuellement un répertoire partagé.";
}




















