using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using System.Threading;
using System.Reflection;
using System.Runtime.InteropServices;
[assembly:AssemblyVersion("1.0.0.0")]
[assembly:AssemblyInformationalVersion("1.0.0-rc.2")]
[assembly:AssemblyCompany("Pigeon chanceux")]
[assembly:AssemblyProduct("SEC LAB")]
static class Start {
 [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint flags);
 [STAThread] public static int Main(string[] args){
  bool test=args.Length==1&&(args[0]=="--test");
  try{
   if(!Environment.Is64BitProcess||new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)||!SetDefaultDllDirectories(0x800))throw new UnauthorizedAccessException();
   using(var k=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
    if(k==null||Convert.ToInt32(k.GetValue("Release",0))<528040||!Convert.ToString(Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine","PowerShellVersion","")).StartsWith("5.1."))throw new NotSupportedException("Prérequis");
   Environment.CurrentDirectory=Environment.SystemDirectory;
   Environment.SetEnvironmentVariable("PATH",Environment.SystemDirectory);
   Environment.SetEnvironmentVariable("PSModulePath",Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\Modules"));
   foreach(var pair in new[]{"ProgramFiles","LocalApplicationData","UserProfile","ApplicationData"}){
    string key=pair=="LocalApplicationData"?"LOCALAPPDATA":pair=="ApplicationData"?"APPDATA":pair;
    Environment.SetEnvironmentVariable(key,Environment.GetFolderPath((Environment.SpecialFolder)Enum.Parse(typeof(Environment.SpecialFolder),pair)));
   }
   if(args.Length>0&&!test&&!(args.Length==1&&args[0]=="--portable"))return 2;
   bool portable=test||args.Length>0;
   if(portable&&!test&&MessageBox.Show("Données à côté du programme. DPAPI reste lié au compte et au poste. Les exports sont en clair. Continuer ?","SEC LAB",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return 0;
   Store.Init(portable);if(test){Store.Data=Path.Combine(Store.Root,"SEC-LAB-Tests");Store.Check(Store.Data);Directory.CreateDirectory(Store.Data);}
   if(test){
    var sw=Stopwatch.StartNew();
    var app=new Application();
    var ui=new PanelWindow();
    ui.Show();ui.UpdateLayout();
    var auditWatch=Stopwatch.StartNew();
    var report=Engine.Audit(false);auditWatch.Stop();
    var file=Store.History("audit").First();
    var read=Store.Read(file);
    if(read.Rows.Any(x=>x.Title=="Inventaire · registre de désinstallation"&&x.State=="Erreur de collecte"))throw new InvalidDataException("Inventaire");
     if(read.Findings==null||!read.Rows.Any(x=>x.Title=="Visual C++ · DLL système, WinSxS et privées"))throw new InvalidDataException("Preuves");
    if(read.Score==null||read.Score.Method!="SL-1"||read.Score.Heading!=report.Score.Heading||!read.Html().Contains("SL-1"))throw new InvalidDataException("Indice");
    if(Trust.CheckUpdate(Store.Exe).IndexOf("verrouillées")<0||Trust.Offline(Store.Exe)==0)throw new InvalidDataException("Signature");
    if(HistoryIndex.Combine("AND",new[]{1,0},false)!=0||HistoryIndex.Combine("OR",new[]{1,-1},false)!=1||HistoryIndex.Combine("AND",new[]{1,-1},true)!=1||HistoryIndex.Combine("X",new[]{1},false)!=0)throw new InvalidDataException("Conditions");
    var synthetic=new object[]{@"C:\Windows\System32\cmd.exe",@"D:\Essai\SEC-LAB.exe","0x20","0x1f","S-1-0-0","%%1938","S-1-16-8192"};
    var series=Enumerable.Range(1,5).Select(i=>ProcessHistory.Create(i,new DateTime(2026,1,1,0,0,i,DateTimeKind.Utc),synthetic)).ToList();
    series.Add(series[0]);var unique=ProcessHistory.Dedup(series);
    if(unique.Length!=5||unique[0].Pid!=32||unique[0].ParentPid!=31||unique[0].Severity!="À examiner"||!unique[0].Terminal||!unique[0].Origin.StartsWith("Parent nommé")||Store.Json.Serialize(unique).Contains("S-1-0-0"))throw new InvalidDataException("Processus");
    var before=new Report{Rows=new[]{new Row{Title="A",Module=1,Level=4,Hash="a"}}};
    var after=new Report{Rows=new[]{new Row{Title="A",Module=1,Level=4,Hash="b"},new Row{Title="A",Module=1,Level=4,Hash="b"}}};
    if(Engine.Compare(before,before).Any()||Engine.Compare(before,after).Count()!=1)throw new InvalidDataException("Dédoublonnage");
    var rule=new HistoryIndex.Rule{arch="*",os="windows",edition="*",exact="*",lo="2.0",hi="3.0",loEq=true};
    if(rule.Verdict("2.0","","")!="Dans la plage"||rule.Verdict("3.0","","")!="Hors plage"||rule.Verdict("2.1rc","","")!="Inconnu")throw new InvalidDataException("Plages");
    var condition=new HistoryIndex.Rule{key="ffmpeg:ffmpeg",platform=1,exact="8.1",conditional=true};
    if(condition.Verdict("9.1","","")!="Hors plage"||condition.Verdict("8.1","","")!="Inconnu")throw new InvalidDataException("Contexte");
    var malformed=new Report{Rows=new[]{new Row{Title="<script>",Detail="<img>",Level=4}}};
    if(malformed.Html().Contains("<script>")||malformed.Html().Contains("<img>"))throw new InvalidDataException("HTML");
    var tamper=File.ReadAllBytes(file);tamper[tamper.Length/2]^=1;
    var bad=Store.Name("rejected");Store.Write(bad,tamper);
    try{Store.Read(bad);throw new InvalidDataException("Altération acceptée");}catch(System.Security.Cryptography.CryptographicException){}
    if(read.Rows.Any(x=>x.Title=="Inventaire · registre de désinstallation"&&x.State=="Mesuré")&&!read.Rows.Any(x=>x.Title=="Couverture des produits"))throw new InvalidDataException("Couverture");
    if(read.Measured<5||read.Rows.Length!=report.Rows.Length||read.Share().Contains("Detail")||!read.Html().Contains("SEC LAB"))throw new InvalidDataException();
    if(read.Rows.Any(x=>String.IsNullOrWhiteSpace(x.Title)||x.Level<0||x.Level>4))throw new InvalidDataException("Ligne");
    if(read.Rows.Any(x=>x.Title=="Dernière création Windows Backup"&&x.State=="Erreur de collecte"))throw new InvalidDataException("Windows Backup");
    var old=Store.Decisions();
    if(old.Count==0)Store.Save(Store.Name("decision"),Store.Json.Serialize(new System.Collections.Generic.Dictionary<string,string>{{"Essai","Reporté · v3.5"}}));
    if(Store.Decisions().Count==0)throw new InvalidDataException("Décisions");
    foreach(var invalid in new[]{@"\\invalid\share\file.evtx",Store.Exe+":stream",Path.Combine(Store.Root,@"..\sample.evtx")}){
     try{Store.Check(invalid);throw new Exception("Chemin accepté");}catch(IOException){}
    }
    var broken=Path.Combine(Store.Data,"20000101-000000-000.choices");
    if(!File.Exists(broken))Store.Write(broken,new byte[128]);
    try{Legacy.Preview(broken);throw new Exception("Import accepté");}catch(System.Security.Cryptography.CryptographicException){}
    var marker="__INERT_INPUT__";
    var choice=Advice.For(new Row{Title="À confirmer · "+marker,Detail="; "+marker});
    if(choice.Kind!=Topic.Software||choice.Diagnostic.Contains(marker)||Advice.Items.Any(a=>a.Executable))throw new InvalidDataException("Catalogue");
    var batch=Enumerable.Range(0,512).Select(i=>Store.Name("decision")).ToArray();
    if(batch.Distinct().Count()!=batch.Length||!batch.SequenceEqual(batch.OrderBy(x=>x,StringComparer.Ordinal)))throw new InvalidDataException("Horodatage");
    var saved=Store.Decisions();
    var probe=new System.Collections.Generic.Dictionary<string,string>(saved);probe["Recette"]="À vérifier";
    Store.Save(Store.Name("decision"),Store.Json.Serialize(probe));
    if(Store.Decisions()["Recette"]!="À vérifier")throw new InvalidDataException("Suivi");
    Store.Save(Store.Name("decision"),Store.Json.Serialize(saved));
    if(Store.Decisions().Count!=saved.Count)throw new InvalidDataException("Restauration");
    ui.Reload();ui.CheckPages();ui.Close();
    var p=Process.GetCurrentProcess();
    string log="v"+Engine.Version+" · "+read.Coverage+" · CVE "+read.CVE+" · constats "+read.Risks+" · ms "+sw.ElapsedMilliseconds+" · audit ms "+auditWatch.ElapsedMilliseconds+" · cpu ms "+p.TotalProcessorTime.TotalMilliseconds+" · pic "+p.PeakWorkingSet64+" · octets "+new FileInfo(file).Length+" · "+String.Join(", ",read.Rows.Where(x=>x.State=="Erreur de collecte").Select(x=>x.Title));
    Store.Write(Store.Name("ok"),Encoding.UTF8.GetBytes(log));return 0;
   }
   new Application().Run(new PanelWindow());return 0;
  }catch(Exception e){
   if(test){try{Store.Write(Store.Name("error"),Encoding.UTF8.GetBytes(e.ToString()));}catch{}}
   else MessageBox.Show("Démarrage refusé ou données illisibles. Utiliser un compte standard et un dossier local sans lien. "+e.GetType().Name,"SEC LAB");
   return 1;
  }
 }
}
