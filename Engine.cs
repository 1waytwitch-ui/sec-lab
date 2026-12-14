using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Web.Script.Serialization;
using System.Reflection;
using System.Management.Automation;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
public static class LocalRights {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFile(string p,uint access,uint share,IntPtr security,uint mode,uint attrs,IntPtr template);
 public static string Writable(string p){
  using(var h=CreateFile(p,2,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   if(!h.IsInvalid)return "oui (écrire ou créer)";
   return Marshal.GetLastWin32Error()==5?"refusée":"indéterminée";
  }
 }
}
public class Row {
 public int Module,Level;
 public string Category;
 public string Title,Detail,State,Hash;
}
public class Report {
 public SecurityScore Score;
 public int? Potential; public int Measured,Unknown,Covered,Total;
 public Row[] Rows;
 public string Stamp;
 public string Version;
 public bool Monitor;
 public int Risks {get{return Rows.Count(r=>r.Level<4);}}
 public Finding[] Findings;
 public bool Incomplete;
 public string Coverage {get{return Measured+" / "+(Measured+Unknown);}}
 public string CVE {get{return Covered+" / "+Total;}}
 public string Share(){return Store.Json.Serialize(new{Version,Measured,Unknown,Covered,Total,Risks});}
 public string Html(){
  var b=new StringBuilder("<!doctype html><html lang=fr><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline'\"><title>SEC LAB</title><style>body{background:#09141d;color:#d9ecf4;font:16px Segoe UI;margin:5%}summary,h1{color:#47dec4}details{padding:10px}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>SEC LAB</h1>");
  b.Append(System.Net.WebUtility.HtmlEncode(Stamp+" · "+Risks+" constats · collectes "+Coverage+" · CVE partielle "+CVE));
  if(Score!=null)b.Append("<pre>"+System.Net.WebUtility.HtmlEncode(Score.Heading+"\n"+Score.Message+"\n"+Score.Explanation)+"</pre>");
  foreach(var r in Rows)b.Append("<details><summary>"+System.Net.WebUtility.HtmlEncode(r.Title+" · "+r.Category+" · "+r.State)+"</summary><pre>"+System.Net.WebUtility.HtmlEncode(r.Detail)+"</pre></details>");
  if(Findings!=null)foreach(var x in Findings)b.Append("<details><summary>"+System.Net.WebUtility.HtmlEncode(x.Id+" · "+x.Product+" · "+Finding.Labels[x.Status])+"</summary><pre>"+System.Net.WebUtility.HtmlEncode(x.Describe() )+"</pre>"+(ReviewIndex.ValidId(x.Id)?"<a target=\"_blank\" rel=\"noreferrer noopener\" href=\""+ReviewIndex.Url(x.Id)+"\">Fiche officielle CVE</a>":"")+"</details>");
  return b.ToString()+"</html>";
 }
}
static class Store {
 public static readonly string Exe=Assembly.GetExecutingAssembly().Location;
 public static readonly string Root=Path.GetDirectoryName(Exe);
 public static readonly string Local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
 public static string Data,Cache;
 public static JavaScriptSerializer Json{get{return new JavaScriptSerializer{MaxJsonLength=12000000,RecursionLimit=20};}}
 static byte[] entropy=Encoding.UTF8.GetBytes("SEC LAB reports 3");
 public static void Check(string p){
  if(p.Length<3||!Path.IsPathRooted(p)||p.StartsWith(@"\\")||p.Substring(3).Contains(":")||Path.GetFullPath(p)!=p)throw new IOException();
  for(string s=p;s!=null;s=Path.GetDirectoryName(s)){
   try{if((File.GetAttributes(s)&FileAttributes.ReparsePoint)!=0)throw new IOException("Lien refusé");}
   catch(FileNotFoundException){}catch(DirectoryNotFoundException){}
  }
 }
 public static void Init(bool portable){
  Check(Exe);
  Data=Path.Combine(portable?Root:Local,portable?"SEC-LAB-Data":"SEC LAB 3");
  Cache=Path.Combine(portable?Data:Local,"SEC LAB Catalogs 1");
  foreach(string p in new[]{Data,Cache}){Check(p);Directory.CreateDirectory(p);Check(p);}
 }
 public static void Write(string path,byte[] b){
  Check(path);
  using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(b,0,b.Length);f.Flush(true);}
 }
 public static void Save(string p,string s){
  Write(p,ProtectedData.Protect(Encoding.UTF8.GetBytes(s),entropy,DataProtectionScope.CurrentUser));
 }
 public static string Load(string p){return Encoding.UTF8.GetString(LoadBytes(p));}
 public static T Catalog<T>(string p){
  var bytes=LoadBytes(p);
  try{
   var config=new System.Runtime.Serialization.Json.DataContractJsonSerializerSettings{UseSimpleDictionaryFormat=true,MaxItemsInObjectGraph=1500000};
   var json=new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(T),config);
   using(var stream=new MemoryStream(bytes,false))return (T)json.ReadObject(stream);
  }catch(System.Runtime.Serialization.SerializationException){return Json.Deserialize<T>(Encoding.UTF8.GetString(bytes));}
 }
 static byte[] LoadBytes(string p){
  Check(p);
  using(var f=File.OpenRead(p)){
   if(f.Length<32||f.Length>16000000)throw new IOException();
   return ProtectedData.Unprotect(new BinaryReader(f).ReadBytes((int)f.Length),entropy,DataProtectionScope.CurrentUser);
  }
 }
 public static IEnumerable<string> History(string ext){
  Check(Data);
  return Directory.EnumerateFiles(Data,"*."+ext).Where(p=>System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(p),@"^\d{8}-\d{6}-\d{7}\."+ext+"$")).OrderByDescending(p=>p);
 }
 static readonly object sequenceLock=new object();
 static long sequence;
 public static string Name(string ext){
  lock(sequenceLock){
   string result;
   do{
    sequence=Math.Max(sequence+1,DateTime.UtcNow.Ticks);
    result=Path.Combine(Data,new DateTime(sequence,DateTimeKind.Utc).ToString("yyyyMMdd-HHmmss-fffffff",System.Globalization.CultureInfo.InvariantCulture)+"."+ext);
   }while(File.Exists(result));
   return result;
  }
 }
 public static Report Read(string p){
  var r=Json.Deserialize<Report>(Load(p));
  if(r==null||r.Rows==null||r.Rows.Length>5000||r.Rows.Any(x=>x==null||x.Module<0||x.Module>10||x.Level<0||x.Level>4||x.Title==null)||r.Covered<0||r.Unknown<0||r.Total<r.Covered||r.Measured<0)throw new InvalidDataException();
  if(r.Findings!=null&&(r.Findings.Length>24000||r.Findings.Any(x=>x==null||x.Status<0||x.Status>=Finding.Labels.Length||String.IsNullOrEmpty(x.Product)||x.Severity==null||(!String.IsNullOrEmpty(x.Id)&&!ReviewIndex.ValidId(x.Id)))))throw new InvalidDataException();
  return r;
 }
 public static Dictionary<string,string> Reviews(){
  string path=History("review").FirstOrDefault();
  if(path==null)return new Dictionary<string,string>();
  var items=Json.Deserialize<Dictionary<string,string>>(Load(path));
  if(items==null||items.Count>10000||items.Any(i=>!System.Text.RegularExpressions.Regex.IsMatch(i.Key,"^[A-F0-9]{20}$")||(i.Value!="Validée"&&i.Value!="Refusée")))throw new InvalidDataException();
  return items;
 }
 public static Dictionary<string,string> Decisions(){
  var p=History("decision").FirstOrDefault();
  if(p==null)return new Dictionary<string,string>();
  var decisions=Json.Deserialize<Dictionary<string,string>>(Load(p));
  if(decisions==null||decisions.Count>5000||decisions.Any(x=>String.IsNullOrEmpty(x.Key)||x.Value==null||x.Value.Length>2048))throw new InvalidDataException();
  return decisions;
 }
}
static class Engine {
 public const string Version="1.0.0 RC.2";
 public static volatile string Stage="";
 public static string Run(bool refresh){
  if(!refresh)return Invoke(false);
  using(var gate=new System.Threading.Mutex(false,@"Local\SEC-LAB-Catalogs-1")){
   try{if(!gate.WaitOne(0))return "Actualisation déjà en cours.";}catch(System.Threading.AbandonedMutexException){}
   try{Stage="KEV";var result=Invoke(true);
    if(result.Contains("NVD différentiel validé"))Store.Save(Store.Name("sync36"),DateTime.Now.ToString("dd/MM/yyyy HH:mm"));
    return result;
   }finally{Stage="";gate.ReleaseMutex();}
  }
 }
 static string Invoke(bool refresh,System.Threading.CancellationToken token=default(System.Threading.CancellationToken),ReviewIndex board=null){
  using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Engine"))
  using(var reader=new StreamReader(stream,Encoding.UTF8))
  using(var ps=PowerShell.Create()){
   ps.Runspace.SessionStateProxy.SetVariable("rcBoard",board);
   ps.Runspace.SessionStateProxy.SetVariable("reportStage",new Action<string>(s=>Stage=s));
   ps.Runspace.SessionStateProxy.SetVariable("historyIndex",new HistoryIndex(Store.Cache));
   ps.Runspace.SessionStateProxy.SetVariable("identityReviews",Store.Reviews());
   ps.AddScript(reader.ReadToEnd()).AddArgument(Store.Cache).AddArgument(Store.Exe).AddArgument(refresh);
   token.ThrowIfCancellationRequested();
   if(!token.CanBeCanceled)return ReadResult(ps,ps.Invoke());
   var pending=ps.BeginInvoke();
   using(var done=pending.AsyncWaitHandle){
    if(System.Threading.WaitHandle.WaitAny(new[]{done,token.WaitHandle})==1){
     ps.Stop();token.ThrowIfCancellationRequested();
    }
    var output=ps.EndInvoke(pending);
    token.ThrowIfCancellationRequested();
    return ReadResult(ps,output);
   }
  }
 }
 static string ReadResult(PowerShell ps,System.Collections.Generic.IList<PSObject> data){
   if(ps.HadErrors&&data.Count==0)throw new InvalidDataException("Collecte incomplète");
   if(data.Count!=1)throw new InvalidDataException("Sortie moteur "+data.Count);
   return data[0].ToString(); }
 public static Report Audit(bool monitor,System.Threading.CancellationToken token=default(System.Threading.CancellationToken)){
  var board=new ReviewIndex();
  var r=Store.Json.Deserialize<Report>(Invoke(false,token,board));r.Version=Version;r.Monitor=monitor;
  token.ThrowIfCancellationRequested();
  var rows=r.Rows.ToList();
  r.Findings=board.List();r.Incomplete=board.Truncated;
  if(r.Incomplete)foreach(var f in r.Findings.Where(x=>x.Status==2)){
   f.Status=4;f.Reason="Examen incomplet · "+f.Reason;
  }
  r.Potential=r.Findings.Where(x=>ReviewIndex.ValidId(x.Id)).GroupBy(x=>x.Id).Count(g=>ReviewIndex.Bucket(g)==1);
  if(board.Truncated)rows.Add(new Row{Title="Détail CVE incomplet",Detail="Limite du relevé atteinte. Compteurs partiels, aucune exclusion globale.",Level=4,Module=2,State="Non vérifié"});
  var activity=ProcessHistory.Collect();rows.Add(activity);if(activity.State=="Mesuré")r.Measured++;else r.Unknown++;
  foreach(var item in rows){
   item.Category=SecurityScore.Potential(item)?"Vulnérabilité potentielle":item.Title.StartsWith("Fin de support")?"Fin de support":item.Level<4||item.State=="Non conforme"?"Configuration à vérifier":item.State=="Erreur de collecte"||item.State=="Accès refusé"?"Collecte indisponible":"Observation";
  }
  foreach(var x in rows.Where(x=>x.Level<4))x.State=new[]{"Critique","Élevé","Modéré","Faible"}[x.Level];
  Report reference=null;string last=null;int ignored=0;
  foreach(string candidate in Store.History("audit").Take(4)){
   try{reference=Store.Read(candidate);last=candidate;break;}catch{ignored++;}
  }
  if(ignored>0)rows.Add(new Row{Title="Historique incomplet",Detail=ignored+" relevé(s) illisible(s) ignoré(s). "+(last==null?"Comparaison suspendue.":"Comparaison avec la dernière référence lisible."),Level=4,Module=3,State="Non vérifié"});
  if(last!=null){
   try{
    var prior=reference;
    if(monitor){
     var previous=File.GetLastWriteTimeUtc(last);
     if(!prior.Monitor||DateTime.UtcNow-previous>TimeSpan.FromMinutes(20))
      rows.Add(new Row{Title="Interruption de surveillance",Detail="Couverture continue non établie depuis "+prior.Stamp+" jusqu’à "+r.Stamp,Level=4,Module=3,State="Non vérifié"});
    }
    foreach(var change in Compare(prior,r))rows.Add(new Row{Title=change,Detail="Depuis "+prior.Stamp+" · vérifier le contexte",Level=4,Module=3,State="Variation"});
   }catch{rows.Add(new Row{Title="Référence illisible",Detail="Comparaison suspendue",Level=4,Module=3});}
  }
  r.Rows=rows.ToArray();
  r.Score=SecurityScore.Evaluate(r,reference!=null&&reference.Findings!=null?reference:null);
  token.ThrowIfCancellationRequested();
  var json=Store.Json.Serialize(r);token.ThrowIfCancellationRequested();
  Store.Save(Store.Name("audit"),json);
  return r;
 }
 public static IEnumerable<string> Compare(Report a,Report b){
  var seen=new HashSet<string>();
  foreach(var x in b.Rows.Where(i=>i.Hash!=null)){
   if(!seen.Add(x.Module+"|"+x.Title))continue;
   var old=a.Rows.FirstOrDefault(i=>i.Module==x.Module&&i.Title==x.Title&&i.Hash!=null);
   if(old==null||old.Hash!=x.Hash)yield return (old==null?"Nouveau contrôle · ":"Variation · ")+x.Title;
  }
  foreach(var x in a.Rows.Where(i=>i.Hash!=null&&!b.Rows.Any(y=>y.Title==i.Title)))yield return "Contrôle absent · "+x.Title;
  foreach(var x in a.Rows.Where(i=>i.Level<4&&!b.Rows.Any(y=>y.Level<4&&y.Title==i.Title)))yield return "Non retrouvé, correction à confirmer · "+x.Title;
  foreach(var x in b.Rows.Where(i=>i.Level<4&&!a.Rows.Any(y=>y.Level<4&&y.Title==i.Title)))yield return "Nouveau constat · "+x.Title;
 }
}
