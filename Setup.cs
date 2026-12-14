using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Windows.Forms;
using System.Runtime.InteropServices;
[assembly:AssemblyVersion("1.0.0.0")]
[assembly:AssemblyInformationalVersion("1.0.0-rc.2")]
[assembly:AssemblyCompany("Pigeon chanceux")]
[assembly:AssemblyProduct("SEC LAB Setup")]
class Setup {
 [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint flags);
 static string Hash(Stream f){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(f));}
 static void Check(string p){
  if(p.StartsWith(@"\\")||!Path.IsPathRooted(p)||Path.GetFullPath(p)!=p)throw new IOException();
  for(string s=p;s!=null;s=Path.GetDirectoryName(s)){
   try{if((File.GetAttributes(s)&FileAttributes.ReparsePoint)!=0)throw new IOException();}
   catch(FileNotFoundException){}catch(DirectoryNotFoundException){}
  }
 }
 static void SaveNew(string path,Stream data,string expected){
  Check(path);
  data.Position=0;
  bool created=false;
  try{
   using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
    created=true;data.CopyTo(f);f.Flush(true);
   }
   Check(path);
   using(var f=File.OpenRead(path)){if(Hash(f)!=expected)throw new InvalidDataException();}
  }catch{if(created){Check(path);File.Delete(path);}throw;}
 }
 static bool Matches(string path,string expected){
  Check(path);
  using(var f=File.OpenRead(path))return Hash(f)==expected;
 }
 [STAThread] static int Main(string[] args){
  bool test=args.Length==1&&args[0]=="--verify";
  try{
   if(!SetDefaultDllDirectories(0x800)||new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))throw new UnauthorizedAccessException();
   var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","SEC LAB","1.0.0-rc.2");
   var target=Path.Combine(root,"SEC-LAB.exe");
   var license=Path.Combine(root,"LICENSE");
   Check(target);Check(license);
   using(var terms=Assembly.GetExecutingAssembly().GetManifestResourceStream("LICENSE"))
   using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload")){
    if(Hash(data)!=Pin.Value||Hash(terms)!=Pin.License)throw new InvalidDataException();
    if(test)return 0;
    bool remove=args.Length==1&&args[0]=="--remove";
    if(args.Length>0&&!remove)return 2;
    string prompt=remove?"Retirer SEC-LAB.exe et sa licence MIT si elle est inchangée ?":"Installer SEC-LAB.exe et sa licence MIT sans écrasement ?";
    if(MessageBox.Show(prompt+"\n"+root+"\nLes données et les autres versions seront conservées.","SEC LAB 1.0.0 RC.2 · non signé",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return 0;
    if(remove){
     if(!Matches(target,Pin.Value))throw new InvalidDataException();
     Check(target);File.Delete(target);
     if(File.Exists(license)&&Matches(license,Pin.License))File.Delete(license);
    }else{
     Directory.CreateDirectory(root);Check(target);Check(license);
     if(File.Exists(target)||File.Exists(license))throw new IOException();
     SaveNew(license,terms,Pin.License);
     try{SaveNew(target,data,Pin.Value);}
     catch{if(Matches(license,Pin.License))File.Delete(license);throw;}
    }
    MessageBox.Show(remove?"Copie retirée. Données conservées.":"Application installée dans\n"+root,"SEC LAB");return 0;
   }
  }catch{if(!test)MessageBox.Show("Opération refusée. Vérifier le compte standard, les liens, l’espace, l’intégrité et les conflits de version.","SEC LAB");return 1;}
 }
}
