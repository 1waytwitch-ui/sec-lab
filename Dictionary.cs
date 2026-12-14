using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Linq;
using System.Collections.Generic;
using System.Security.Cryptography;

public sealed partial class HistoryIndex {
 public class DictionaryCache {
  public string hash,stamp;
  public int count,deprecated,advertised;
  public Dictionary<string,string> versions=new Dictionary<string,string>();
 }
 DictionaryCache dictionary;
 bool loaded;
 DictionaryCache CurrentDictionary(){
  if(loaded)return dictionary;
  loaded=true;
  foreach(var file in Directory.EnumerateFiles(folder,"*.cpe41").OrderByDescending(s=>s).Take(4)){
   try{
    var db=Store.Catalog<DictionaryCache>(file);
    if(db.count>0&&db.versions.Count>0&&db.hash.Length==64)return dictionary=db;
   }catch{}
  }
  return null;
 }
 public string FindCpe(string key,string version){
  var db=CurrentDictionary();if(db==null)return "absent";
  string result;
  if(!db.versions.TryGetValue(key+":"+version,out result))return "version non attestée";
  return result;
 }
 static void Record(DictionaryCache db,string record){
  const string prefix="\"cpeName\":\"cpe:2.3:a:";
  int at=record.IndexOf(prefix,StringComparison.Ordinal);
  if(at<0)return;
  at+=prefix.Length;
  int end=record.IndexOf('"',at);
  if(end<0||end-at>512)return;
  var p=record.Substring(at,end-at).Replace("\\\\","\\").Split(':');
  if(p.Length!=10)return;
  string k=p[0]+":"+p[1];
  if(!families.Contains(k)||!Regex.IsMatch(p[2],@"^[0-9]+(\.[0-9]+){1,4}$"))return;
  string id=k+":"+p[2];
  bool retired=record.Contains("\"deprecated\":true");
  if(retired){
   db.deprecated++;
   int pos=record.IndexOf("\"deprecatedBy\"",StringComparison.Ordinal);
   string status="déprécié · remplacement à contrôler";
   if(pos>=0){
    var successor=Regex.Match(record.Substring(pos),@"""cpeName"":""cpe:2\.3:a:([a-z0-9._-]+:[a-z0-9._-]+:[a-z0-9._-]+):");
    if(successor.Success)status+=" · "+successor.Groups[1].Value;
   }
   if(!db.versions.ContainsKey(id))db.versions[id]=status;
   return;
  }
  if(!record.Contains("\"deprecated\":false"))return;
  if(p.Skip(3).All(v=>v=="*"))db.versions[id]="cpe:2.3:a:"+id+":*:*:*:*:*:*:*";
  else if(!db.versions.ContainsKey(id)||db.versions[id].StartsWith("déprécié"))db.versions[id]="édition à préciser";
 }
 static int Fill(Stream s,byte[] buf,int count){
  int done=0;while(done<count){int n=s.Read(buf,done,count-done);if(n==0)break;done+=n;}return done;
 }
 static void Tar(Stream source,DictionaryCache db,long limit,SHA256 sha){
  byte[] head=new byte[512],chunk=new byte[65536];
  int index=0,expected=0;
  long offset=0;
  while(Fill(source,head,512)==512){
   Require(offset<=limit);
   if(head.All(b=>b==0))continue;
   string path=Encoding.ASCII.GetString(head,0,100).TrimEnd('\0');
   Require(head[156]==48&&Regex.IsMatch(path,@"^nvdcpe-2\.0-chunks/nvdcpe-2\.0-chunk-\d{5}\.json$"));
   long length=Convert.ToInt64(Encoding.ASCII.GetString(head,124,12).Trim(' ','\0'),8);
   Require(length>0&&length<200000000&&++index<100);
   long left=length;int before=db.count,rows=0;
   string pending="";
   const string marker="\"cpe\":{";
   while(left>0){
    int n=(int)Math.Min(chunk.Length,left);
    Require(Fill(source,chunk,n)==n);
    sha.TransformBlock(chunk,0,n,null,0);left-=n;offset+=n;Require(offset<=limit);
    string text=pending+Encoding.ASCII.GetString(chunk,0,n);
    if(rows==0){
     int total=Int32.Parse(Regex.Match(text,@"""totalResults""\s*:\s*(\d+)").Groups[1].Value);
     if(expected==0)expected=total;
     Require(expected==total&&Int32.Parse(Regex.Match(text,@"""startIndex""\s*:\s*(\d+)").Groups[1].Value)==index);
     rows=Int32.Parse(Regex.Match(text,@"""resultsPerPage""\s*:\s*(\d+)").Groups[1].Value);
    }
    int start=text.IndexOf(marker,StringComparison.Ordinal);
    Require(start>=0);
    int next;
    while((next=text.IndexOf(marker,start+marker.Length,StringComparison.Ordinal))>=0){
     db.count++;Record(db,text.Substring(start,next-start));start=next;
    }
    pending=text.Substring(start);Require(pending.Length<2000000);
   }
   db.count++;Record(db,pending);Require(db.count-before==rows);
   int pad=(int)((512-length%512)%512);
   Require(Fill(source,head,pad)==pad);
  }
  sha.TransformFinalBlock(chunk,0,0);
  db.advertised=expected;
  if(db.count<=0||db.count>expected||offset!=limit||db.versions.Count==0)throw new InvalidDataException("CPE "+db.count+"/"+expected+" · "+offset+"/"+limit+" · "+db.versions.Count);
 }
 public string SyncCpe(){
  string url="https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0";
  string meta;
  using(var res=Fetch(url+".meta",16384))
  using(var sr=new StreamReader(res.GetResponseStream())){
   var buf=new char[16385];int n=sr.ReadBlock(buf,0,buf.Length);Require(n<buf.Length);meta=new string(buf,0,n);
  }
  var db=new DictionaryCache{hash=Field(meta,"sha256","[a-fA-F0-9]{64}").ToUpperInvariant(),stamp=Field(meta,"lastModifiedDate","[0-9T:+.Z-]+")};
  var old=CurrentDictionary();
  if(old!=null&&old.hash==db.hash)return "CPE inchangé · "+old.count+"/"+old.advertised;
  if(old!=null)Require(DateTimeOffset.Parse(db.stamp)>=DateTimeOffset.Parse(old.stamp));
  long size=Int64.Parse(Field(meta,"size","[0-9]+"));Require(size<1500000000);
  using(var res=Fetch(url+".tar.gz",150000000))
  using(var zip=new GZipStream(res.GetResponseStream(),CompressionMode.Decompress))
  using(var sha=SHA256.Create())
{
   Tar(zip,db,size,sha);
   Require(BitConverter.ToString(sha.Hash).Replace("-","")==db.hash);
  }
  var path=Path.Combine(folder,DateTime.UtcNow.ToString("yyyyMMddHHmmssfffffff")+".cpe41");
  var data=Store.Json.Serialize(db);Store.Save(path,data);Require(Store.Load(path)==data);
  dictionary=db;
  return "CPE · "+db.count+"/"+db.advertised+" fiches · "+db.versions.Count+" identités/version · "+db.deprecated+" dépréciations repérées";
 }
}

















