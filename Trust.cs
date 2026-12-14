using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Diagnostics;
public static class Trust {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
 class FileInfoNative {
  public uint size=(uint)Marshal.SizeOf(typeof(FileInfoNative));
  [MarshalAs(UnmanagedType.LPWStr)] public string path;
  public IntPtr handle,known;
 }
 [StructLayout(LayoutKind.Sequential)]
 class Data {
  public uint size=(uint)Marshal.SizeOf(typeof(Data));
  public IntPtr callbacks,sip;
  public uint ui=2,revocation=0,choice=1;
  public IntPtr file;
  public uint action=0;
  public IntPtr state,url;
  public uint flags=0x1000,context=0;
 }
 [DllImport("wintrust.dll",ExactSpelling=true)]
 static extern int WinVerifyTrust(IntPtr window,ref Guid action,[In]Data data);
 public static int Offline(string path){
  Store.Check(path);
  using(var f=File.OpenRead(path)){
   var info=new FileInfoNative{path=path,handle=f.SafeFileHandle.DangerousGetHandle()};
   var request=new Data{file=Marshal.AllocHGlobal(Marshal.SizeOf(info))};
   try{
    Marshal.StructureToPtr(info,request.file,false);
    var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    return WinVerifyTrust(new IntPtr(-1),ref action,request);
   }finally{Marshal.DestroyStructure(request.file,typeof(FileInfoNative));Marshal.FreeHGlobal(request.file);GC.KeepAlive(f);}
  }
 }
 public static string Digest(byte[] bytes){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","");}
 // No trusted release key is provisioned in this development build.
 static readonly string PublisherSha256="";
 public static string CheckUpdate(string file){
  if(PublisherSha256.Length!=64)return "Mises à jour verrouillées · aucun certificat de publication approuvé.";
  Store.Check(file);
  using(var stream=File.OpenRead(file)){
   if(stream.Length>64000000||Offline(file)!=0)throw new InvalidDataException();
   using(var cert=new X509Certificate2(X509Certificate.CreateFromSignedFile(file))){
    if(Digest(cert.RawData)!=PublisherSha256)throw new InvalidDataException();
   }
   var v=FileVersionInfo.GetVersionInfo(file);
   if(v.ProductName!="SEC LAB"||v.OriginalFilename!="SEC-LAB.exe"||new Version(v.FileVersion)<=typeof(Trust).Assembly.GetName().Version)throw new InvalidDataException();
   return "Candidat vérifié uniquement. Aucune installation automatique.";
  }
 }
}





















