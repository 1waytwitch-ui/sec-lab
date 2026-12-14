using System;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

// Indices éditeurs publics. Aucun argument réseau ne dépend du poste.
public sealed partial class HistoryIndex {
 public class Metrics {public Metric[] cvssMetricV31,cvssMetricV30;}
 public class Metric {public Vector cvssData;}
 public class Vector {public string privilegesRequired,attackVector;}
 public class Intel {
  public string date;
  public Dictionary<string,string> data=new Dictionary<string,string>();
 }
 public class PythonEntry {public string[] aliases; public string id,withdrawn;public Link[] references;}
 public class Link {public string url;}
 readonly Dictionary<string,Intel> local=new Dictionary<string,Intel>();
 Intel LoadIntel(string source){
  if(local.ContainsKey(source))return local[source];
  foreach(string p in Directory.EnumerateFiles(folder,"*."+source).OrderByDescending(x=>x).Take(4)){
   try{
    var i=Store.Json.Deserialize<Intel>(Store.Load(p));var date=DateTime.ParseExact(i.date,"yyyy-MM-dd",CultureInfo.InvariantCulture);
    if(date.Date>DateTime.UtcNow.Date||i.data.Count==0)continue;
    return local[source]=i;
   }catch{}
  }
  return local[source]=new Intel();
 }
 public string Hint(string source,string id){
  if(!new[]{"epss42","psf421","seven42"}.Contains(source)||!ident.IsMatch(id))return "";
  var i=LoadIntel(source);string result;
  if(i.date==null||DateTime.ParseExact(i.date,"yyyy-MM-dd",CultureInfo.InvariantCulture)<DateTime.UtcNow.Date.AddDays(source=="epss42"?-7:-30))return "";
  return i.data.TryGetValue(id,out result)?result:"";
 }
 public string Freshness(){
  return String.Join(" · ",new[]{"epss42","psf421","seven42"}.Select(x=>x+" "+(LoadIntel(x).date??"absent")));
 }
 static byte[] Download(string url,int max){
  using(var res=Fetch(url,max))
  using(var stream=res.GetResponseStream())
  using(var dst=new MemoryStream()){
   byte[] buf=new byte[16384];int n;var timer=System.Diagnostics.Stopwatch.StartNew();
   while((n=stream.Read(buf,0,buf.Length))>0){Require(dst.Length+n<=max&&timer.Elapsed.TotalSeconds<60);dst.Write(buf,0,n);}
   Require(res.ContentLength<0||res.ContentLength==dst.Length);return dst.ToArray();
  }
 }
 public string UpdateIntel(string source){
  var today=DateTime.UtcNow.ToString("yyyy-MM-dd");
  var db=new Intel{date=today};var prev=LoadIntel(source);
  if(prev.date==today)return source+" · cache du jour";
  if(source=="epss42"){
   var ids=new HashSet<string>();
   for(int year=DateTime.UtcNow.Year;year>=2020;year--){
    var y=Last(year);if(y==null)continue;
    foreach(var r in y.byProduct.Values.SelectMany(x=>x))ids.Add(r.id);
   }
   const string host="https://epss.empiricalsecurity.com/";
   var q=(HttpWebRequest)WebRequest.Create(host+"epss_scores-current.csv.gz");
   q.Proxy=null;q.AllowAutoRedirect=false;q.Timeout=15000;
   string url=host+"epss_scores-current.csv.gz";
   using(var res=(HttpWebResponse)q.GetResponse()){
    if(res.StatusCode==HttpStatusCode.Redirect||res.StatusCode==HttpStatusCode.MovedPermanently){
     string location=res.Headers["Location"];
     Require(Regex.IsMatch(location,@"^epss_scores-\d{4}-\d\d-\d\d\.csv\.gz\z"));url=host+location;
    }
   }
   using(var zip=new GZipStream(new MemoryStream(Download(url,30000000)),CompressionMode.Decompress))
   using(var sr=new StreamReader(zip)){
    var line=sr.ReadLine();var match=Regex.Match(line,@"score_date[=:](\d{4}-\d\d-\d\d)");Require(match.Success);
    db.date=match.Groups[1].Value;Require(sr.ReadLine().Trim()=="cve,epss,percentile");
    int count=0;
    while((line=sr.ReadLine())!=null){
     Require(++count<1500000&&line.Length<180);var parts=line.Split(',');Require(parts.Length==3);
     if(!ids.Contains(parts[0]))continue;
     double value=Double.Parse(parts[1],CultureInfo.InvariantCulture);Require(value>=0&&value<=1);
     db.data[parts[0]]=value.ToString("P2",CultureInfo.GetCultureInfo("fr-FR"));
    }
    Require(count>100000);
   }
  }else if(source=="seven42"){
   string text=Encoding.UTF8.GetString(Download("https://www.7-zip.org/history.txt",2000000));
   string release=null;
   foreach(string s in text.Split('\n')){
    var h=Regex.Match(s,@"^(\d\d\.\d\d)\s+\d{4}-\d\d-\d\d");if(h.Success)release=h.Groups[1].Value;
    var c=Regex.Match(s,@"^- (CVE-\d{4}-\d{4,8})\s*:");
    if(release!=null&&c.Success)db.data[c.Groups[1].Value]=release+(s.Contains("on 32-bit builds")?"|x86":"");
   }
  }else if(source=="psf421"){
   var changes=Encoding.UTF8.GetString(Download("https://docs.python.org/3.12/whatsnew/changelog.html",13000000));
   var fixes=new Dictionary<string,string>();
   string release=null;
   foreach(string line in changes.Split('\n')){
    if(line.Contains("<h2>"))release=null;
    var h=Regex.Match(line,@"<h2>Python (3\.12\.\d+)(?: final)?<");if(h.Success)release=h.Groups[1].Value;
    if(release==null)continue;
    foreach(Match m in Regex.Matches(line,@"(?:gh-|issues/)(\d{4,8})\b"))fixes[m.Groups[1].Value]=release;
   }
   using(var z=new ZipArchive(new MemoryStream(Download("https://codeload.github.com/psf/advisory-database/zip/refs/heads/main",25000000)),ZipArchiveMode.Read)){
    long total=0;
    foreach(var entry in z.Entries){
     if(!Regex.IsMatch(entry.FullName,@"^advisory-database-main/advisories/python/PSF-\d+-\d+\.json\z"))continue;
     total+=entry.Length;Require(total<30000000&&entry.Length<=500000);
     PythonEntry e;
     using(var sr=new StreamReader(entry.Open()))e=Store.Json.Deserialize<PythonEntry>(sr.ReadToEnd());
     if(e.withdrawn!=null||e.aliases==null||!Regex.IsMatch(e.id,@"^PSF-\d+-\d+$"))continue;
     string version="";
     foreach(var link in e.references??new Link[0]){
      var m=Regex.Match(link.url??"",@"^https://github\.com/python/cpython/issues/(\d+)$");
      if(m.Success&&fixes.ContainsKey(m.Groups[1].Value))version=fixes[m.Groups[1].Value];
     }
     foreach(var id in e.aliases)if(ident.IsMatch(id))db.data[id]=e.id+"|"+version;
    }
   }
  }else throw new ArgumentException();
  Require(db.data.Count>0&&String.CompareOrdinal(db.date,today)<=0&&String.CompareOrdinal(db.date,prev.date)>=0);
  var file=Path.Combine(folder,DateTime.UtcNow.ToString("yyyyMMddHHmmssfffffff")+"."+source);
  string json=Store.Json.Serialize(db);Store.Save(file,json);Require(Store.Load(file)==json);local[source]=db;
  return source+" · "+db.date+" · "+db.data.Count+" références";
 }
 // Logique ternaire. Une plateforme absente de la preuve ne devient jamais vraie par défaut.
 public static int Combine(string op,int[] facts,bool negate){
  if(facts==null||facts.Length==0||(op!="AND"&&op!="OR")||facts.Any(x=>x< -1||x>1))return 0;
  int answer=op=="AND"?facts.Min():facts.Max();return negate?-answer:answer;
 }
 static int Platform(MatchRow match){
  if(match.vulnerable||String.IsNullOrEmpty(match.criteria))return 0;
  var p=match.criteria.Split(':');
  if(p.Length!=13||p[2]!="o")return 0;
  if(p[3]=="linux"||p[3]=="apple"||p[4]=="android")return -1;
  if(p[3]!="microsoft"||p[4]!="windows"||p.Skip(5).Any(x=>x!="*"))return 0;
  if(match.versionStartIncluding!=null||match.versionStartExcluding!=null||match.versionEndIncluding!=null||match.versionEndExcluding!=null)return 0;
  return 1;
 }
 static int Condition(Config c,Node n,MatchRow selected){
  if(c.negate||n.negate||c.children!=null||n.nodes!=null||n.children!=null)return 0;
  var primary=Combine(n.@operator,n.cpeMatch.Select(m=>m==selected?1:Platform(m)).ToArray(),false);
  if(c.nodes.Length==1)return c.@operator==null||c.@operator=="OR"||c.@operator=="AND"?primary:0;
  if(c.@operator=="OR")return primary;
  if(c.@operator!="AND")return 0;
  return Combine("AND",c.nodes.Select(x=>x==n?primary:x.children!=null||x.nodes!=null||x.cpeMatch==null?0:Combine(x.@operator,x.cpeMatch.Select(Platform).ToArray(),x.negate)).ToArray(),false);
 }
}














