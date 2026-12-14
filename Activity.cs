using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

public class Creation {
 public string Image,Parent,User,Elevation,Signer,Time,Severity,Origin;
 public long Record,Pid,ParentPid,Ticks;
 public bool Terminal;
 public int Repetitions;
}
static class ProcessHistory {
 [StructLayout(LayoutKind.Sequential)]struct AuditPolicy {public Guid sub;public uint flags;public Guid category;}
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool AuditQuerySystemPolicy(ref Guid sub,uint count,out IntPtr policy);
 [DllImport("advapi32.dll")]static extern void AuditFree(IntPtr p);
 public static string Policy(){
  IntPtr ptr=IntPtr.Zero;
  try{
   var id=new Guid("0cce922b-69ae-11d9-bed3-505054503030");
   if(!AuditQuerySystemPolicy(ref id,1,out ptr))return "Stratégie non lisible en compte standard";
   var state=(AuditPolicy)Marshal.PtrToStructure(ptr,typeof(AuditPolicy));
   return (state.flags&1)!=0?"Audit des succès actif":"Audit des succès non signalé";
  }catch{return "Stratégie indisponible";}finally{if(ptr!=IntPtr.Zero)AuditFree(ptr);}
 }
 static string Token(string value){return Trust.Digest(Encoding.UTF8.GetBytes(value)).Substring(0,12);}
 static long Id(object value){
  long result;var text=Convert.ToString(value);
  if(text.StartsWith("0x",StringComparison.OrdinalIgnoreCase))return Int64.TryParse(text.Substring(2),System.Globalization.NumberStyles.HexNumber,null,out result)?result:0;
  return Int64.TryParse(text,out result)?result:0;
 }
 static readonly string system=Environment.GetFolderPath(Environment.SpecialFolder.Windows)+@"\";
 static readonly string programs=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)+@"\";
 static bool Safe(string p){
  return !String.IsNullOrEmpty(p)&&p.Length<260&&Regex.IsMatch(p,@"^[A-Za-z]:\\[^:<>""|?*\x00-\x1f]+\.exe$",RegexOptions.IgnoreCase)&&!p.Contains("..")&&!Regex.IsMatch(p,@"(?i)wallet|password|token|secret|seed|vault|private|[a-z0-9]{40,}");
 }
 static string Clean(string p){
  if(!Safe(p))return "Non renseigné ou masqué";
  if(p.StartsWith(system,StringComparison.OrdinalIgnoreCase)||p.StartsWith(programs,StringComparison.OrdinalIgnoreCase))return p;
  return @"#"+Token(Path.GetDirectoryName(p))+@"\"+Path.GetFileName(p);
 }
 static string Base(string p){return Safe(p)?Path.GetFileName(p).ToLowerInvariant():"";}
 static readonly HashSet<string> terminals=new HashSet<string>(new[]{"cmd.exe","powershell.exe","powershell_ise.exe","pwsh.exe","conhost.exe","openconsole.exe","windowsterminal.exe","wt.exe","wsl.exe","bash.exe","netstat.exe"});
 internal static Creation Create(long record,DateTime utc,IList<object> fields){
  var path=Convert.ToString(fields[0]);var parent=Convert.ToString(fields[1]);string sid=Convert.ToString(fields[4]);
  var token=Convert.ToString(fields[5]);var label=Convert.ToString(fields[6]);
  return new Creation{Image=Clean(path),Parent=Clean(parent),Pid=Id(fields[2]),ParentPid=Id(fields[3]),Record=record,Time=utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),Ticks=utc.Ticks,
   User=String.IsNullOrEmpty(sid)?"inconnu":"#"+Token(sid),Elevation=label=="S-1-16-16384"?"Système":label=="S-1-16-12288"||token=="%%1937"?"Élevé":token=="%%1938"?"Limité":label=="S-1-16-8192"?"Moyen":"Indéterminé",
   Terminal=terminals.Contains(Base(path)),Origin=Base(parent)=="sec-lab.exe"?"Parent nommé SEC LAB · identité à vérifier":"Autre ou inconnu",Signer="Non vérifiée",Severity="Information"};
 }
 internal static Creation[] Dedup(IEnumerable<Creation> input){
  var rows=input.GroupBy(x=>x.Record+"|"+x.Ticks+"|"+x.Pid).Select(g=>g.First()).OrderByDescending(x=>x.Ticks).ToArray();
  foreach(var g in rows.GroupBy(x=>x.Image+"|"+x.Parent+"|"+x.User+"|"+(x.Ticks/TimeSpan.TicksPerMinute))){
   int n=g.Count();foreach(var x in g){x.Repetitions=n;x.Severity=n>=5&&x.Terminal?"À examiner":"Information";}
  }
  return rows;
 }
 public static Creation[] ReadHistory(){
  var rows=new List<Creation>();
  foreach(var f in Store.History("events").Take(32)){
   try{var items=Store.Json.Deserialize<Creation[]>(Store.Load(f));if(items.Length<=500)rows.AddRange(items.Where(x=>x!=null&&x.Image!=null&&x.Parent!=null));}catch{}
  }
  return Dedup(rows).Take(5000).ToArray();
 }
 public static Row Collect(string source=null){
  var row=new Row{Level=4,Module=3,Title="Créations de processus · 4688",Category="Observation",State="Non vérifié",Detail=Policy()};
  try{
   if(source!=null){
    Store.Check(source);
    if(!source.EndsWith(".evtx",StringComparison.OrdinalIgnoreCase)||new DriveInfo(Path.GetPathRoot(source)).DriveType!=DriveType.Fixed||new FileInfo(source).Length>134217728)throw new IOException();
   }
   var query=source!=null?new EventLogQuery(source,PathType.FilePath,"*[System[(EventID=4688) and Provider[@Name='Microsoft-Windows-Security-Auditing']]]"){ReverseDirection=true}:new EventLogQuery("Security",PathType.LogName,"*[System[(EventID=4688) and Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[timediff(@SystemTime) <= 86400000]]]"){ReverseDirection=true};
   string[] fields={"NewProcessName","ParentProcessName","NewProcessId","ProcessId","SubjectUserSid","TokenElevationType","MandatoryLabel"};
   var data=new List<Creation>();var signed=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
   int ownPid;DateTime started;
   using(var current=System.Diagnostics.Process.GetCurrentProcess()){ownPid=current.Id;started=current.StartTime.ToUniversalTime();}
   using(var selector=new EventLogPropertySelector(fields.Select(n=>"Event/EventData/Data[@Name='"+n+"']")))
   using(var reader=new EventLogReader(query)){
    for(int i=0;i<500;i++){
     using(var item=(EventLogRecord)reader.ReadEvent()){
      if(item==null)break;
      if(!item.TimeCreated.HasValue||!item.RecordId.HasValue)continue;
      var values=item.GetPropertyValues(selector);
      var ev=Create(item.RecordId.Value,item.TimeCreated.Value.ToUniversalTime(),values);
      if(source==null&&ev.ParentPid==ownPid&&String.Equals(Convert.ToString(values[1]),Store.Exe,StringComparison.OrdinalIgnoreCase)&&item.TimeCreated.Value.ToUniversalTime()>=started)ev.Origin="Parent SEC LAB courant · PID, chemin et période concordants";
      if(source==null&&Safe(ev.Image)&&ev.Image.StartsWith(system,StringComparison.OrdinalIgnoreCase)&&signed.Count<20){
       if(!signed.ContainsKey(ev.Image)){
        try{signed[ev.Image]=Trust.Offline(ev.Image)==0?"Signature actuelle acceptée hors ligne":"Signature actuelle non établie";}catch{signed[ev.Image]="Fichier non vérifiable";}
       }
       ev.Signer=signed[ev.Image];
      }
      data.Add(ev);
     }
    }
   }
   var unique=Dedup(data);
   if(source!=null){
    row.State="Aperçu EVTX non authentifié";
    row.Detail=unique.Length+" créations sur 500 maximum, hors historique local.\n"+String.Join("\n",unique.Select(e=>e.Time+" · "+e.Severity+" · "+e.User+" · "+e.Elevation+" · "+e.Image+" ("+e.Pid+") ← "+e.Parent+" ("+e.ParentPid+") · "+e.Origin));
    return row;
   }
   var last=Store.History("events").FirstOrDefault();
   var previous=new HashSet<string>();
   if(last!=null)try{foreach(var e in Store.Json.Deserialize<Creation[]>(Store.Load(last)))previous.Add(e.Record+"|"+e.Ticks);}catch{}
   if(unique.Any(e=>!previous.Contains(e.Record+"|"+e.Ticks)))Store.Save(Store.Name("events"),Store.Json.Serialize(unique));
   row.State="Mesuré";row.Detail+=" · "+unique.Length+" créations · "+unique.Count(x=>x.Terminal)+" terminaux ou outils console · "+unique.Count(x=>x.Origin.StartsWith("Parent "))+" avec parent nommé SEC LAB · fenêtre glissante de 24 h limitée aux 500 derniers événements";
   row.Hash=Token(String.Join(",",unique.Select(x=>x.Record.ToString())));
  }catch(UnauthorizedAccessException){row.State="Accès refusé";row.Detail+=" · lecture du journal Security refusée";}
   catch(Exception ex){row.Detail+=" · historique indisponible · "+ex.GetType().Name;}
  return row;
 }
}














