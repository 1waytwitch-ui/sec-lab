using System;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Linq;
static class Legacy {
 static Dictionary<string,object> Read(string path){
  Store.Check(path);
  using(var f=File.OpenRead(path)){
   if(f.Length<32||f.Length>5242880)throw new InvalidDataException();
   byte[] plain=ProtectedData.Unprotect(new BinaryReader(f).ReadBytes((int)f.Length),Encoding.UTF8.GetBytes("SEC LAB v2.2"),DataProtectionScope.CurrentUser);
   return Store.Json.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(plain));
  }
 }
 public static string Preview(string path){
  if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path),@"^\d{8}-\d{6}-\d{3}\.(slab|choices)$"))throw new InvalidDataException();
  var data=Read(path);bool slab=path.EndsWith(".slab");
  if(slab){
   if((string)data["date"]!=Path.GetFileNameWithoutExtension(path)||(int)data["schema"]!=15)throw new InvalidDataException();
   var html=Path.ChangeExtension(path,".html");Store.Check(html);
   using(var f=File.OpenRead(html)){
    if(f.Length>10000000||Trust.Digest(new BinaryReader(f).ReadBytes((int)f.Length))!=(string)data["html"])throw new InvalidDataException();
   }
  }
  var list=new List<string>();
  foreach(var item in (System.Collections.IEnumerable)data[slab?"ledger":"items"]){
   if(list.Count>=4096)throw new InvalidDataException();
   var d=(Dictionary<string,object>)item;
   if(!(d["title"] is string)||!(d["decision"] is string)||((string)d["title"]).Length>512||((string)d["decision"]).Length>2048)throw new InvalidDataException();
   list.Add(d["title"]+" · "+d["decision"]+(slab?" · "+d["status"]:""));
  }
  return "Historique uniquement · "+Path.GetFileName(path)+"\n"+String.Join("\n",list);
 }
}





















