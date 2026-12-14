using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Net;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

// Les années et familles sont fixes pour tous les postes. Aucune requête par logiciel.
public sealed partial class HistoryIndex {
 public class Rule {
  public string privileges,vector;
  public int platform;
  public string key,id,exact,edition,os,arch,lo,hi;
  public bool conditional,loEq,hiEq;
  static readonly Regex validVersion=new Regex(@"^[0-9]{1,7}(\.[0-9]{1,7}){1,3}\z",RegexOptions.CultureInvariant);
  static Version Numeric(string s){
   if(String.IsNullOrEmpty(s)||!validVersion.IsMatch(s))return null;
   var pieces=s.Split('.');
   return new Version(Int32.Parse(pieces[0]),Int32.Parse(pieces[1]),pieces.Length>2?Int32.Parse(pieces[2]):0,pieces.Length>3?Int32.Parse(pieces[3]):0);
  }
  public string Verdict(string v,string cpu,string variant){
   var original=Initial(v,cpu,variant);
   if(original!="Inconnu")return original;
   var current=Numeric(v);if(current==null)return original;
   if(key=="7-zip:7-zip"&&id=="CVE-2025-11001"&&current>=new Version(25,0,0,0))return "Hors plage";
   if(key!="ffmpeg:ffmpeg"||platform!=1)return original;
   // Une version exacte incompatible suffit à exclure cette branche, jamais à la confirmer.
   if(exact!="*"&&String.IsNullOrEmpty(lo)&&String.IsNullOrEmpty(hi)){
    var expected=Numeric(exact);
    if(expected!=null&&expected!=current)return "Hors plage";
    if(Regex.IsMatch(exact??"", @"^[0-9]{1,4}$")&&current.Major!=Int32.Parse(exact))return "Hors plage";
   }
   if(!conditional&&exact=="*"&&!hiEq&&Regex.IsMatch(hi??"", @"^[0-9]{1,4}$")&&current.Major>=Int32.Parse(hi))return "Hors plage";
   return original;
  }
  public string Initial(string v,string cpu,string variant){
   const string unknown="Inconnu",yes="Dans la plage",no="Hors plage";
   if(platform<0)return no;
   if(conditional||(os!="*"&&os!="windows")||(arch!="*"&&(String.IsNullOrEmpty(cpu)||!String.Equals(arch,cpu,StringComparison.OrdinalIgnoreCase)))||(edition!="*"&&(String.IsNullOrEmpty(variant)||!String.Equals(edition,variant,StringComparison.OrdinalIgnoreCase))))return unknown;
   var x=Numeric(v);if(x==null)return unknown;
   if(exact!="*"){
    var e=Numeric(exact);
    if(e==null||!String.IsNullOrEmpty(lo)||!String.IsNullOrEmpty(hi))return unknown;
    return x==e?yes:no;
   }
   var a=Numeric(lo);var b=Numeric(hi);
   if((a==null&&b==null)||(!String.IsNullOrEmpty(lo)&&a==null)||(!String.IsNullOrEmpty(hi)&&b==null)||(a!=null&&b!=null&&a>=b))return unknown;
   if((a!=null&&(x<a||(x==a&&!loEq)))||(b!=null&&(x>b||(x==b&&!hiEq))))return no;
   return yes;
  }
 }
 public class Year {
  public int year,total;
  public string hash,stamp; public int schema;
  public Dictionary<string,List<Rule>> byProduct=new Dictionary<string,List<Rule>>();
 }
 public class MatchRow {
  public bool vulnerable {get;set;}
  public string criteria {get;set;}
  public string versionStartIncluding,versionStartExcluding,versionEndIncluding,versionEndExcluding;
 }
 public class Node {
  public string @operator;
  public bool negate;
  public object children,nodes;
  public MatchRow[] cpeMatch;
 }
 public class Config {
  public string @operator;
  public bool negate;
  public Node[] nodes;
  public object children;
 }
 public class Item { public Metrics metrics; public string id,vulnStatus; public Config[] configurations; }
 public class Entry { public Item cve; }
 static readonly HashSet<string> families=new HashSet<string>(("github:desktop libreoffice:libreoffice kde:krita gimp:gimp blender:blender keepass:keepass qbittorrent:qbittorrent google:chrome microsoft:edge microsoft:visual_studio_code tailscale:tailscale 7-zip:7-zip python:python nodejs:node.js mozilla:firefox videolan:vlc_media_player teamviewer:teamviewer notepad-plus-plus:notepad\\+\\+ malwarebytes:malwarebytes docker:docker_desktop wireshark:wireshark microsoft:.net gitforwindows:git brave:brave anydesk:anydesk zoom:zoom google:earth_pro rarlab:winrar microsoft:powershell microsoft:teams microsoft:edge_chromium adobe:acrobat_reader_dc oracle:jre oracle:jdk filezilla-project:filezilla mozilla:thunderbird winscp:winscp putty:putty obsproject:obs_studio rustdesk:rustdesk microsoft:windows_terminal oracle:vm_virtualbox oracle:virtualbox nvidia:gpu_display_driver nvidia:display_driver nvidia:geforce_experience nvidia:nvidia_app amd:chipset_software amd:ryzen_master amd:ryzen_master_sdk intel:wireless_bluetooth audacityteam:audacity audacity:audacity telegram:telegram_desktop telegram:desktop discord:discord inkscape:inkscape microsoft:onedrive microsoft:windows_subsystem_for_linux microsoft:visual_c\\+\\+_redistributable microsoft:edge_webview2_runtime openbsd:openssh microsoft:openssh ffmpeg:ffmpeg realtek:ethernet_controller_driver realtek:audio_driver epicgames:epic_games_launcher epicgames:epic_online_services logitech:g_hub gnupg:gnupg gpg4win:gpg4win gnu:gnupg obsidian:obsidian raspberrypi:rpi-imager raspberrypi:raspberry_pi_imager electronic_arts:ea_app blizzard:battle.net ubisoft:connect valve:counter-strike_2 lmstudio:lm_studio msi:afterburner").Split(' '));
 static readonly Regex candidate=new Regex(@"cpe:2\.3:a:("+String.Join("|",families.Select(k=>Regex.Escape(k.Replace("\\","\\\\"))))+"):",RegexOptions.CultureInvariant|RegexOptions.Compiled);
 static readonly Regex header=new Regex(@"^\s*""cve""\s*:\s*\{\s*$");
 static readonly Regex ident=new Regex(@"^CVE-[0-9]{4}-[0-9]{4,8}$");

 static void Require(bool v){if(!v)throw new InvalidDataException("Flux NVD incomplet");}
 static void Parse(Year y,string record,JavaScriptSerializer json){
  if(!candidate.IsMatch(record))return;
  int end=record.LastIndexOf('}');
  Require(end>0);
  var c=json.Deserialize<Entry>("{"+record.Substring(0,end+1)).cve;
  Require(c!=null&&c.id!=null&&ident.IsMatch(c.id));
  if(c.configurations==null||c.vulnStatus=="Rejected"||c.vulnStatus=="Deferred")return;
  foreach(var cfg in c.configurations){
   if(cfg.nodes==null)continue;
   foreach(var n in cfg.nodes){
    if(n.cpeMatch==null)continue;
    foreach(var m in n.cpeMatch){
     if(!m.vulnerable||m.criteria==null||m.criteria.Length>512)continue;
     var p=m.criteria.Split(':');
     if(p.Length!=13||p[0]!="cpe"||p[1]!="2.3"||p[2]!="a")continue;
     var key=p[3]+":"+p[4];if(!families.Contains(key))continue;
     var r=new Rule{key=key,id=c.id,exact=p[5],edition=p[7],os=p[10],arch=p[11],lo=m.versionStartIncluding??m.versionStartExcluding??"",hi=m.versionEndIncluding??m.versionEndExcluding??"",loEq=m.versionStartIncluding!=null,hiEq=m.versionEndIncluding!=null};
     r.platform=Condition(cfg,n,m);
     if(c.metrics!=null){
      var vectors=c.metrics.cvssMetricV31??c.metrics.cvssMetricV30;
      if(vectors!=null&&vectors.Length>0&&vectors[0].cvssData!=null){
       var cv=vectors[0].cvssData;
       if(new[]{"NONE","LOW","HIGH"}.Contains(cv.privilegesRequired))r.privileges=cv.privilegesRequired;
       if(new[]{"NETWORK","ADJACENT_NETWORK","LOCAL","PHYSICAL"}.Contains(cv.attackVector))r.vector=cv.attackVector;
      }
     }
     r.conditional=r.platform==0||p[6]!="*"||p[8]!="*"||p[9]!="*"||p[12]!="*"||(r.loEq&&m.versionStartExcluding!=null)||(r.hiEq&&m.versionEndExcluding!=null)||c.vulnStatus=="Awaiting Analysis"||c.vulnStatus=="Undergoing Analysis";
     if(r.lo.Length>64||r.hi.Length>64||r.exact.Length>64)continue;
     if(!y.byProduct.ContainsKey(key))y.byProduct.Add(key,new List<Rule>());
     y.byProduct[key].Add(r);
    }
   }
  }
 }
 static HttpWebResponse Fetch(string url,long limit){
  var q=(HttpWebRequest)WebRequest.Create(url);q.Proxy=null;q.AllowAutoRedirect=false;q.UseDefaultCredentials=false;q.Timeout=30000;q.ReadWriteTimeout=20000;q.UserAgent="SEC-LAB/4";
  var res=(HttpWebResponse)q.GetResponse();
  if(res.StatusCode!=HttpStatusCode.OK||res.ContentLength>limit){res.Dispose();throw new InvalidDataException();}
  return res;
 }
 readonly string folder;
 public HistoryIndex(string cache){Store.Check(cache);folder=cache;}
 static string Field(string meta,string name,string format){
  var m=Regex.Match(meta,"(?m)^"+name+@":\s*("+format+@")\s*$");Require(m.Success);return m.Groups[1].Value;
 }
 public class Projection {
  public string fingerprint;
  public Year subset;
 }
 int reused;
 Year Selected(int year,string[] keys){
  if(Store.Cache==null||!String.Equals(Path.GetFullPath(Store.Cache),folder,StringComparison.OrdinalIgnoreCase))return Last(year);
  try{
   Store.Check(folder);
   var source=Directory.EnumerateFiles(folder,year+"-*.nvd42").OrderByDescending(x=>x).FirstOrDefault();
   if(source==null)return null;
   Store.Check(source);
   if(new FileInfo(source).Length>16000000)return Last(year);
   string digest;
   using(var stream=File.OpenRead(source))using(var sha=SHA256.Create())digest=BitConverter.ToString(sha.ComputeHash(stream));
   string identity=Trust.Digest(Encoding.UTF8.GetBytes("SL55|"+digest+"|"+String.Join("|",keys)));
   string file=source+".local55";
   Store.Check(file);
   if(File.Exists(file)){
    var hit=Store.Catalog<Projection>(file);
    if(hit.fingerprint==identity&&hit.subset.year==year&&hit.subset.total>0&&hit.subset.byProduct.All(x=>keys.Contains(x.Key)&&x.Value.All(r=>r.key==x.Key&&ident.IsMatch(r.id)))){
     reused++;return hit.subset;
    }
    return Last(year);
   }
   var all=Last(year);if(all==null)return null;
   if(Directory.EnumerateFiles(folder,year+"-*.nvd42").Count()!=1)return all;
   var subset=new Year{schema=all.schema,hash=all.hash,stamp=all.stamp,total=all.total,year=year};
   foreach(var key in keys)if(all.byProduct.ContainsKey(key))subset.byProduct.Add(key,all.byProduct[key]);
   try{Store.Save(file,Store.Json.Serialize(new Projection{fingerprint=identity,subset=subset}));}catch{}
   return subset;
  }catch{return Last(year);}
 }
 Year Last(int year){
  Store.Check(folder);
  foreach(var path in Directory.EnumerateFiles(folder,year+"-*.nvd42").OrderByDescending(x=>x).Take(4)){
   try{
    var y=Store.Catalog<Year>(path);
    if(y.year==year&&y.total>0&&y.byProduct.Count<=families.Count&&y.byProduct.All(x=>families.Contains(x.Key)&&x.Value.All(r=>r.key==x.Key&&ident.IsMatch(r.id))))return y;
   }catch{}
  }
  return null;
 }
 public string Sync(int year){
  Require(year>=2020&&year<=DateTime.UtcNow.Year);
  var old=Last(year);
  string url="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"+year;
  string meta;
  using(var response=Fetch(url+".meta",16384))
  using(var sr=new StreamReader(response.GetResponseStream())){
   var buf=new char[16385];int len=sr.ReadBlock(buf,0,buf.Length);Require(len<buf.Length);meta=new string(buf,0,len);
  }
  var y=new Year{schema=47,year=year,hash=Field(meta,"sha256","[a-fA-F0-9]{64}").ToUpperInvariant(),stamp=Field(meta,"lastModifiedDate","[0-9T:+.Z-]+")};
  if(old!=null&&old.schema==47&&old.hash==y.hash)return year+" · inchangé · "+old.total;
  if(old!=null)Require(DateTimeOffset.Parse(y.stamp)>=DateTimeOffset.Parse(old.stamp));
  long size=Int64.Parse(Field(meta,"size","[0-9]+"));
  Require(size>0&&size<=1200000000);
  var timer=Stopwatch.StartNew();
  var json=new JavaScriptSerializer{MaxJsonLength=8000000,RecursionLimit=48};
  using(var response=Fetch(url+".json.gz",120000000))
  using(var gz=new GZipStream(response.GetResponseStream(),CompressionMode.Decompress))
  using(var sha=SHA256.Create())
  using(var crypto=new CryptoStream(gz,sha,CryptoStreamMode.Read))
  using(var sr=new StreamReader(crypto,new UTF8Encoding(false,true),false,65536)){
   var b=new StringBuilder();int count=0;string line;long chars=0;
   while((line=sr.ReadLine())!=null){
    chars+=line.Length;
    Require(chars<=size&&b.Length<7900000&&timer.Elapsed.TotalSeconds<240);
    if(line.IndexOf("\"cve\"",StringComparison.Ordinal)>=0&&header.IsMatch(line)){
     if(count==0){var match=Regex.Match(b.ToString(),@"""totalResults""\s*:\s*(\d+)");Require(match.Success);y.total=Int32.Parse(match.Groups[1].Value);}
     else Parse(y,b.ToString(),json);
     count++;b.Clear();
    }
    b.AppendLine(line);
   }
   Require(count>0&&count==y.total);
   var last=b.ToString();int close=last.LastIndexOf(']');Require(close>0);Parse(y,last.Substring(0,close),json);
   Require(BitConverter.ToString(sha.Hash).Replace("-","")==y.hash);
  }
  var data=Store.Json.Serialize(y);Require(data.Length<7800000);
  Store.Check(folder);
  string file=Path.Combine(folder,year+"-"+DateTime.UtcNow.ToString("yyyyMMddHHmmssfffffff")+".nvd42");
  Store.Save(file,data);Require(Store.Load(file)==data);
  return year+" · "+y.total+" fiches · "+y.byProduct.Sum(x=>x.Value.Count)+" plages · "+y.byProduct.Count+" produits";
 }
 public string Summary="";
 public Rule[] Read(string[] keys){
  reused=0;keys=keys.Where(k=>families.Contains(k)).Distinct().OrderBy(k=>k,StringComparer.Ordinal).ToArray();
  var list=new List<Rule>();var info=new List<string>();
  for(int year=DateTime.UtcNow.Year;year>=2020;year--){
   var y=Selected(year,keys);if(y==null)continue;
   var age=DateTimeOffset.UtcNow-DateTimeOffset.Parse(y.stamp);
   info.Add(year+" ("+(y.schema==47?"":"ancien périmètre, synchroniser · ")+y.total+", "+y.stamp+(age.TotalDays>30?", obsolète":"")+")");
   if(age.TotalDays>30||age.TotalDays< -1)continue;
   foreach(var key in keys)if(y.byProduct.ContainsKey(key))list.AddRange(y.byProduct[key]);
  }
  Summary=info.Count==0?"Historique NVD absent":"NVD annuel · "+String.Join(" · ",info);
  Summary+=" · "+reused+" index locaux réutilisés";
  return list.ToArray();
 }
}


























