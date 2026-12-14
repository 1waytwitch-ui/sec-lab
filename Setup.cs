using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Windows.Forms;
using System.Runtime.InteropServices;
[assembly:AssemblyVersion("1.0.0.0")]
[assembly:AssemblyInformationalVersion("1.0.0-rc")]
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
 [STAThread] static int Main(string[] args){
  bool test=args.Length==1&&args[0]=="--verify";
  try{
   if(!SetDefaultDllDirectories(0x800)||new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))throw new UnauthorizedAccessException();
   var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","SEC LAB","1.0.0");
   var target=Path.Combine(root,"SEC-LAB.exe");
   Check(target);
   using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload")){
    if(Hash(data)!=Pin.Value)throw new InvalidDataException();
    if(test)return 0;
    bool remove=args.Length==1&&args[0]=="--remove";
    if(args.Length>0&&!remove)return 2;
    if(MessageBox.Show((remove?"Retirer uniquement la copie identique de":"Installer sans écrasement")+"\n"+target+"\nLes données et les autres versions seront conservées.","SEC LAB 1.0.0 · non signé",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return 0;
    if(remove){
     using(var f=File.OpenRead(target)){if(Hash(f)!=Pin.Value)throw new InvalidDataException();}
     Check(target);File.Delete(target);
    }else{
     Directory.CreateDirectory(root);Check(target);data.Position=0;
     using(var f=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None)){data.CopyTo(f);f.Flush(true);}
     using(var f=File.OpenRead(target)){if(Hash(f)!=Pin.Value)throw new InvalidDataException();}
    }
    MessageBox.Show(remove?"Copie retirée. Données conservées.":"Application installée dans\n"+root,"SEC LAB");return 0;
   }
  }catch{if(!test)MessageBox.Show("Opération refusée. Vérifier le compte standard, les liens, l’espace, l’intégrité et les conflits de version.","SEC LAB");return 1;}
 }
}
