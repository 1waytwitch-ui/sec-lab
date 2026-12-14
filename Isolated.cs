// Recette uniquement. Aucun mécanisme d'élévation. Un seul échange local.
using System;
using System.IO;
using System.IO.Pipes;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Linq;
using System.Management;
using Microsoft.Win32;
using System.Threading;
using Microsoft.Win32.SafeHandles;
public class Isolated {
 [StructLayout(LayoutKind.Sequential)]struct AuditPolicy {public Guid sub;public uint flags;public Guid category;}
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool AuditQuerySystemPolicy(ref Guid sub,uint count,out IntPtr policy);
 [DllImport("advapi32.dll")]static extern void AuditFree(IntPtr p);
 public static uint AuditFlags(){
  var id=new Guid("0cce922b-69ae-11d9-bed3-505054503030");IntPtr p;
  Check(AuditQuerySystemPolicy(ref id,1,out p));
  try{return ((AuditPolicy)Marshal.PtrToStructure(p,typeof(AuditPolicy))).flags;}finally{AuditFree(p);}
 }
 const string root=@"C:\Windows\SecLabQualification";
 static readonly string self=Path.Combine(root,"Probe.exe");
 static readonly SecurityIdentifier admins=new SecurityIdentifier("S-1-5-32-544");
 static readonly WindowsIdentity principal=WindowsIdentity.GetCurrent();
 static readonly bool elevated=new WindowsPrincipal(principal).IsInRole(WindowsBuiltInRole.Administrator);
 static readonly Stopwatch age=Stopwatch.StartNew();
 [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint flags);
 [DllImport("kernel32.dll")]static extern bool GetNamedPipeClientProcessId(SafePipeHandle h,out uint id);
 [DllImport("kernel32.dll")]static extern bool GetNamedPipeServerProcessId(SafePipeHandle h,out uint id);
 [DllImport("kernel32.dll")]static extern IntPtr OpenProcess(int access,bool inherit,uint pid);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool QueryFullProcessImageName(IntPtr h,int flags,StringBuilder name,ref int length);
 static void Check(bool yes){if(!yes)throw new InvalidDataException("Refus");}
 static void Verify(string path){
  Check((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
  FileSystemSecurity acl=Directory.Exists(path)?(FileSystemSecurity)Directory.GetAccessControl(path):File.GetAccessControl(path);
  Check(acl.GetOwner(typeof(SecurityIdentifier)).Equals(admins)||acl.GetOwner(typeof(SecurityIdentifier)).Value=="S-1-5-18");
  foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))){
   if(rule.AccessControlType==AccessControlType.Allow&&rule.IdentityReference.Value!="S-1-5-18"&&!rule.IdentityReference.Equals(admins))
    Check((rule.FileSystemRights&(FileSystemRights.Write|FileSystemRights.Delete|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership|FileSystemRights.DeleteSubdirectoriesAndFiles))==0);
  }
 }
 static string Digest(string file){
  Verify(file);
  using(var sha=SHA256.Create())using(var f=File.OpenRead(file))return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","");
 }
 static void Peer(PipeStream pipe,bool server){
  uint pid;
  Check(server?GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid):GetNamedPipeServerProcessId(pipe.SafePipeHandle,out pid));
  var handle=OpenProcess(4096,false,pid);
  Check(handle!=IntPtr.Zero&&pid!=Process.GetCurrentProcess().Id);
  try{
   var path=new StringBuilder(512);int len=path.Capacity;
   Check(QueryFullProcessImageName(handle,0,path,ref len)&&String.Equals(path.ToString(),self,StringComparison.OrdinalIgnoreCase));
  }finally{CloseHandle(handle);}
 }
 static byte[] Receive(Stream io,int count){
  var frame=new byte[count];
  for(int off=0;off<count;){
   int n=io.Read(frame,off,count-off);Check(n>0&&age.Elapsed.TotalSeconds<14);off+=n;
  }
  return frame;
 }
 static int Instances(string scope,string query){
  try{
   var options=new EnumerationOptions{Timeout=TimeSpan.FromSeconds(2),ReturnImmediately=true};
   using(var search=new ManagementObjectSearcher(scope,query,options))
   using(var list=search.Get()){
    int n=0;foreach(ManagementObject row in list){using(row){if(++n>1024)return -1;}}
    return n;
   }
  }catch{return -1;}
 }
 static int Protection(){
  try{
   using(var search=new ManagementObjectSearcher(@"root\CIMV2\Security\MicrosoftVolumeEncryption","SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='C:'"))
   using(var list=search.Get()){
    foreach(ManagementObject row in list){using(row){if(row["ProtectionStatus"] is uint){uint v=(uint)row["ProtectionStatus"];if(v<=2)return (int)v;}}}
   }
  }catch{}return 255;
 }
 static int Exclusions(){
  try{
   int n=0;
   foreach(string type in new[]{"Paths","Extensions","Processes","IpAddresses"}){
    using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\"+type,false)){
     if(key==null)return -1;n+=key.ValueCount;
    }
   }
   return n;
  }catch{return -1;}
 }
 static int Count(string log,string query){
  using(var reader=new EventLogReader(new EventLogQuery(log,PathType.LogName,query){ReverseDirection=true})){
   int n=0;while(n<500){using(var e=reader.ReadEvent()){if(e==null)break;n++;}}return n;
  }
 }
 static void RunServer(string name){
  var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
  acl.AddAccessRule(new PipeAccessRule(principal.User,PipeAccessRights.ReadWrite,AccessControlType.Allow));
  acl.AddAccessRule(new PipeAccessRule(admins,PipeAccessRights.FullControl,AccessControlType.Allow));
  using(var pipe=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.None,512,512,acl)){
   pipe.WaitForConnection();Peer(pipe,true);
   pipe.RunAsClient(delegate{
    using(var token=WindowsIdentity.GetCurrent(true)){
     Check(token!=null&&token.User.Equals(principal.User)&&!new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator));
    }
   });
   var request=Receive(pipe,33);Check(request[0]==49);
   var reply=Enumerable.Repeat((byte)255,129).ToArray();
   Encoding.ASCII.GetBytes("SL35").CopyTo(reply,0);Array.Copy(request,1,reply,4,32);
   BitConverter.GetBytes(1).CopyTo(reply,109);
   var count=Count("Security","*[System[(EventID=4688) and Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[timediff(@SystemTime) <= 300000]]]");
   BitConverter.GetBytes(count).CopyTo(reply,113);
   int tpm=Instances(@"root\CIMV2\Security\MicrosoftTpm","SELECT IsEnabled_InitialValue FROM Win32_Tpm");
   int disks=Instances(@"root\Microsoft\Windows\Storage","SELECT Temperature FROM MSFT_StorageReliabilityCounter");
   int exclusions=Exclusions();
   reply[108]=(byte)Protection();
   BitConverter.GetBytes(tpm).CopyTo(reply,117);
   BitConverter.GetBytes(disks).CopyTo(reply,121);
   BitConverter.GetBytes(exclusions).CopyTo(reply,125);
   Console.WriteLine("Instances TPM "+tpm+", disques "+disks+", exclusions "+exclusions+", protection C "+reply[108]+" (-1 ou 255 = inconnu)");

   pipe.Write(reply,0,129);pipe.Flush();
   Check(Receive(pipe,1)[0]==1);
   Console.WriteLine("OK IPC standard/admin, lecture Security 4688 "+count+", controle du client et accusé de réception");
  }
 }
 static void RunClient(string name){
  using(var gate=new ReplyGate())
  using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.None,TokenImpersonationLevel.Identification)){
   pipe.Connect(7000);Peer(pipe,false);
   var request=new byte[33];request[0]=49;gate.Challenge().CopyTo(request,1);pipe.Write(request,0,33);
   var reply=gate.Accept(Receive(pipe,129));Check(BitConverter.ToInt32(reply,113)>0);
   try{gate.Accept(reply);throw new Exception();}catch(FormatException){}
   var file=Path.Combine(root,"Creation.evtx");Verify(file);
   var assembly=Assembly.LoadFrom(Path.Combine(root,"SEC-LAB.exe"));
   var row=assembly.GetType("ProcessHistory").GetMethod("Collect").Invoke(null,new object[]{file});
   var detail=(string)row.GetType().GetField("Detail").GetValue(row);
   Check(detail.IndexOf("hostname.exe",StringComparison.OrdinalIgnoreCase)>=0&&detail.Contains("←")&&detail.Contains("créations"));
   Check(detail.IndexOf("Probe.exe",StringComparison.OrdinalIgnoreCase)<0);
   pipe.WriteByte(1);pipe.Flush();
  }
 }
 static int Main(string[] args){
  try{
   Check(SetDefaultDllDirectories(0x800)&&Environment.UserName.StartsWith("WDAGUtilityAccount",StringComparison.OrdinalIgnoreCase));
   Check(args.Length==1&&args[0].Length==32&&Guid.ParseExact(args[0],"N")!=Guid.Empty);
   Check(String.Equals(Assembly.GetExecutingAssembly().Location,self,StringComparison.OrdinalIgnoreCase));
   Verify(root);var pins=Path.Combine(root,"pins.txt");Verify(pins);var values=File.ReadAllLines(pins);
   Check(values.Length==2&&Digest(self)==values[0]&&Digest(Path.Combine(root,"SEC-LAB.exe"))==values[1]);
   var timer=new Timer(x=>Environment.Exit(8),null,15000,Timeout.Infinite);
   if(elevated)RunServer("SL"+args[0]);else RunClient("SL"+args[0]);
   GC.KeepAlive(timer);return 0;
  }catch(Exception e){Console.WriteLine("Refus "+e.GetType().Name+" "+e.StackTrace);return 4;}
 }
}




