using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Diagnostics;
using System.Text.RegularExpressions;

// Status 0 confirmed, 1 possible, 2 scoped exclusion, 3 unevaluated product,
// 4 missing evidence, 5 unsupported series, 6 newer package published.
public sealed class Finding {
 public string Id,Product,Evidence,Severity,Fix,Reason,Action;
 public int Status;
 public static readonly string[] Labels={"Vulnérabilité confirmée","Vulnérabilité potentielle","Écartée sur preuves","Produit non évalué","Informations insuffisantes","Logiciel hors support","Mise à jour disponible"};
 public string Describe(){
  return Product+"\nAction · "+Action+"\n"+Labels[Status]+" · "+Reason+"\nCriticité · "+Severity+"\nPreuves · "+Evidence+"\nVersion corrigée · "+Fix;
 }
}
public sealed class ReviewIndex {
 readonly Dictionary<string,Finding> items=new Dictionary<string,Finding>(StringComparer.Ordinal);
 public bool Truncated;
 int closedBytes,openBytes;
 public static bool ValidId(string id){return Regex.IsMatch(id??"",@"\ACVE-[0-9]{4}-[0-9]{4,8}\z");}
 public static string Url(string id){return ValidId(id)?"https://www.cve.org/CVERecord?id="+id:"";}
 public void Add(string id,int status,string product,string evidence,string reason,string severity,string fix,string action){
  if(status<0||status>6||String.IsNullOrWhiteSpace(product)||(!String.IsNullOrEmpty(id)&&!ValidId(id))||
     (status<3&&!ValidId(id)))return;
  var key=id+"\n"+product+"\n"+status+(status==3?"\n"+evidence:"");
  Finding current;
  if(items.TryGetValue(key,out current)){
   if(!current.Evidence.Contains(evidence)&&current.Evidence.Length+evidence.Length<3000&&openBytes<2900000){
    current.Evidence+="\n"+evidence;openBytes+=System.Text.Encoding.UTF8.GetByteCount(evidence)+6;
   }
   return;
  }
  int cost=System.Text.Encoding.UTF8.GetByteCount(product+evidence+reason+severity+fix+action)+220;
  // Independent budgets prevent historical exclusions from displacing open cases.
  if(status==2)closedBytes+=cost;else openBytes+=cost;
  if((status==2?closedBytes>5500000:openBytes>3000000)||items.Count>=24000){Truncated=true;return;}
  items.Add(key,new Finding{Id=id??"",Product=product,Status=status,Evidence=evidence,Reason=reason,
   Severity=severity,Fix=fix,Action=action});
 }
 public Finding[] List(){return items.Values.OrderBy(x=>x.Status).ThenBy(x=>x.Id,StringComparer.Ordinal).ThenBy(x=>x.Product,StringComparer.Ordinal).ToArray();}
 public static int Bucket(IEnumerable<Finding> list){
  // A scoped exclusion never masks another open observation of the same ID.
  int best=2;
  foreach(var x in list){if(x.Status==0)return 0;if(x.Status==1||x.Status==4)best=1;}
  return best;
 }
 public static string Machine(Stream input){
  using(var br=new BinaryReader(input,System.Text.Encoding.UTF8,true)){
   if(input.Length<70||br.ReadUInt16()!=0x5a4d)return "";
   input.Position=60;int offset=br.ReadInt32();
   if(offset<64||offset>input.Length-6||offset>1048576)return "";
   input.Position=offset;if(br.ReadUInt32()!=0x4550)return "";
   ushort machine=br.ReadUInt16();return machine==0x8664?"x64":machine==0x14c?"x86":"";
  }
 }
 // Collect file resources only. Never load a target DLL or execute an installer.
 readonly Dictionary<string,List<string>> files=new Dictionary<string,List<string>>();
 readonly HashSet<string> uncertain=new HashSet<string>();
 bool scanned,incomplete;
 public void Observe(string arch,int major,string source,string file,string pe,string version){
  string key=arch+"/"+major;
  Version v;
  if(arch!=pe||!Version.TryParse(version,out v)||v.Major!=major||v.Build<0){
   uncertain.Add(key);return;
  }
  if(!files.ContainsKey(key))files[key]=new List<string>();
  string row=source+" · "+file+" · PE "+pe+" · "+version;
  if(files[key].Any(x=>!x.EndsWith(" · "+version,StringComparison.Ordinal)))uncertain.Add(key);
  if(!files[key].Contains(row))files[key].Add(row);
 }
 void Probe(string path,string arch,int major,string source){
  try{
   for(string dir=path;dir!=null;dir=Path.GetDirectoryName(dir))
    if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)throw new IOException();
   using(var f=File.OpenRead(path)){
    string cpu=Machine(f);
    var info=FileVersionInfo.GetVersionInfo(path);
    string version=String.Join(".",info.FileMajorPart,info.FileMinorPart,info.FileBuildPart,info.FilePrivatePart);
    Observe(arch,major,source,Path.GetFileName(path),cpu,version);
   }
  }catch(FileNotFoundException){}catch(DirectoryNotFoundException){}
  catch{uncertain.Add(arch+"/"+major);}
 }
 static string[] Names(int major){
  if(major==14)return new[]{"vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll","msvcp140_1.dll","msvcp140_2.dll","concrt140.dll"};
  return new[]{"msvcr"+major+"0.dll","msvcp"+major+"0.dll"};
 }
 readonly HashSet<string> checkedDirs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 public void Embedded(string dir,string arch,string product){
  if(checkedDirs.Count>=16||!checkedDirs.Add(dir))return;
  foreach(int m in new[]{9,10,11,12,14})foreach(var n in Names(m))
   Probe(Path.Combine(dir,n),arch,m,"Privée · "+product);
 }
 public static bool Matches(string declared,string actual,string arch,string pe){
  Version a,b;
  if((pe!="x86"&&pe!="x64")||(!String.IsNullOrEmpty(arch)&&arch!=pe)||
    !Version.TryParse(declared,out a)||!Version.TryParse(actual,out b))return false;
  return a.Major==b.Major&&a.Minor==b.Minor&&Math.Max(0,a.Build)==Math.Max(0,b.Build)&&Math.Max(0,a.Revision)==Math.Max(0,b.Revision);
 }
 public void Collect(){
  if(scanned)return;scanned=true;
  string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
  foreach(string arch in new[]{"x64","x86"}){
   string source=arch=="x64"?"System32":"SysWOW64";
   foreach(int m in new[]{9,10,11,12,14})foreach(var n in Names(m))Probe(Path.Combine(win,source,n),arch,m,source);
  }
  try{
   string store=Path.Combine(win,"WinSxS");
   if((File.GetAttributes(store)&FileAttributes.ReparsePoint)!=0)throw new IOException();
   int count=0;
   foreach(string dir in Directory.EnumerateDirectories(store,"*_microsoft.vc*.crt_*")){
    var match=Regex.Match(Path.GetFileName(dir),@"^(amd64|x86)_microsoft\.vc(9|10|11|12|14)0\.crt_",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    if(!match.Success)continue;
    if(++count>128){incomplete=true;break;}
    string arch=match.Groups[1].Value.ToLowerInvariant()=="amd64"?"x64":"x86";
    int m=Int32.Parse(match.Groups[2].Value);
    foreach(var n in Names(m))Probe(Path.Combine(dir,n),arch,m,"WinSxS");
   }
  }catch{incomplete=true;}
 }
 public string Evidence(int major,string arch){
  var key=arch+"/"+major;
  return (files.ContainsKey(key)?String.Join("\n",files[key].OrderBy(x=>x,StringComparer.Ordinal)):"DLL non observée")+
    (incomplete||uncertain.Contains(key)?" · lecture incomplète ou architecture incohérente":"");
 }
 public string[] Inventory(){
  var keys=files.Keys.Concat(uncertain).Distinct().OrderBy(x=>x,StringComparer.Ordinal);
  return keys.Select(k=>"VC++ "+k+" · "+Evidence(Int32.Parse(k.Split('/')[1]),k.Split('/')[0]))
    .Concat(new[]{incomplete?"WinSxS partiellement lu":"Périmètre limité aux CRT système, WinSxS et dossiers applicatifs ciblés. Usage non prouvé."}).ToArray();
 }
 // The cited Microsoft issue concerns the redistributable installer, not a file version.
 public void Visual(string arch,string package,int rank,string source){
  const string id="CVE-2024-43590";
  Version v;
  if(!Version.TryParse(package,out v)||v.Build<0||!(arch=="x86"||arch=="x64"))return;
  int m=v.Major;
  var floor=new Version(10,0,0);var upper=new Version(14,40,33816);
  string name="Visual C++ "+arch+" · paquet "+package;
  string proof="Registre · "+package+" · "+source+"\n"+Evidence(m,arch);
  string advice="Contrôler le paquet et les copies privées avec l’éditeur. https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/";
  string latest=m==9?"9.0.30729.5677":m==10?"10.0.40219.325":m==11?"11.0.61030.0":m==12?"12.0.40664.0":null;
  if(latest!=null){
   Add("",5,name,proof,"Branche historique hors support selon Microsoft. Le statut de support ne confirme aucune CVE.","Sans objet","Sans objet",advice);
   // A three-part display version can omit a servicing revision.
   var published=new Version(latest);
   if(v.Build<published.Build||(v.Build==published.Build&&v.Revision>=0&&v.Revision<published.Revision))
    Add("",6,name,proof,"Paquet Microsoft plus récent publié. L’entrée peut être résiduelle.","Sans objet",latest,advice);
  }
  bool inRange=v>=floor&&v<upper;
  int status=rank==2||rank!=(inRange?3:1)?4:inRange?1:2;
  string key=arch+"/"+m;
  if(status==2&&(uncertain.Contains(key)||incomplete||!files.ContainsKey(key)))status=4;
  if(status==2&&m==14){
   // Divergent triples signal different builds, never a DLL vulnerability threshold.
   var bits=v.ToString(3)+".";
   if(files[key].Any(x=>!(x.Split('·').Last().Trim()+".").StartsWith(bits,StringComparison.Ordinal)))status=4;
  }
  string reason=status==4?"Preuves incomplètes ou désaccord de périmètre.":status==1?"Version déclarée dans la plage. La présence de l’installateur concerné reste à établir.":"Seul ce paquet déclaré est hors plage. Aucune conclusion sur les autres copies.";
  proof+="\nDLL · "+(uncertain.Contains(key)?"copies divergentes ou lecture partielle":!files.ContainsKey(key)?"preuves manquantes":files[key].Any(x=>!(x.Split('·').Last().Trim()+".").StartsWith(v.ToString(3)+".",StringComparison.Ordinal))?"numérotation différente du paquet, vérifier la dépendance":"même triplet de version, révisions à contrôler");
  Add(id,status,name,proof+"\nMicrosoft · installateur [10.0.0, 14.40.33816[ · https://msrc.microsoft.com/update-guide/vulnerability/"+id,
   reason+" Une version DLL ne remplace jamais une version de paquet.","Élevée · Microsoft",
   m==14?"14.40.33816 (borne de l’installateur v14)":"Non établie sur cette branche. Aucun remplacement par v14 déduit.",advice);
 }
}
