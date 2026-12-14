using System;
using System.Text;
using System.Security.Cryptography;
using System.Diagnostics;
// Validation isolée. Aucun transport ni lancement privilégié.
public sealed class ReplyGate : IDisposable {
 const int Size=129;
 readonly byte[] nonce=new byte[32];
 readonly Stopwatch timer=Stopwatch.StartNew();
 bool spent;
 public ReplyGate(){using(var rng=RandomNumberGenerator.Create())rng.GetBytes(nonce);}
 public byte[] Challenge(){lock(nonce){Check(!spent);return (byte[])nonce.Clone();}}
 static void Check(bool ok){if(!ok)throw new FormatException();}
 public byte[] Accept(byte[] frame){
  lock(nonce){
   Check(!spent);
   try{
    Check(timer.ElapsedMilliseconds<15000 && frame!=null && frame.Length==Size);
    var copy=(byte[])frame.Clone();
    Validate(copy,nonce);
    return copy;
   }finally{Dispose();}
  }
 }
 public void Dispose(){lock(nonce){spent=true;Array.Clear(nonce,0,nonce.Length);}}
 static void Validate(byte[] reply,byte[] challenge){
  Check(challenge!=null&&challenge.Length==32&&reply!=null);
  Check(reply.Length==Size&&Encoding.ASCII.GetString(reply,0,4)=="SL35");
  for(int i=0;i<32;i++)Check(reply[4+i]==challenge[i]);
  Check((reply[36]<=1&&reply[37]<=1)||(reply[36]==255&&reply[37]==255));
  for(int i=38;i<90;i+=2)Check((reply[i]<=5&&reply[i+1]<=2)||(reply[i]==255&&reply[i+1]==255));
  Check((reply[106]<=1&&reply[107]<=1)||(reply[106]==255&&reply[107]==255));
  Check(reply[108]<=2||reply[108]==255);
  int log=BitConverter.ToInt32(reply,109);Check(log==-1||log==1);
  for(int j=113;j<129;j+=4){int count=BitConverter.ToInt32(reply,j);Check(count>=-1&&count<=1000000);}
  for(int i=90;i<106;i+=4){var n=BitConverter.ToInt32(reply,i);Check(n>=-1&&n<=1000000);}
 }

}














// Essai du transport en boucle locale, jamais chargé par l'application.
public static class ChannelTest {
 [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
 static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle h,out uint id);
 [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
 static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle h,out uint id);
 static void Check(bool v){if(!v)throw new FormatException();}
 static byte[] Receive(System.IO.Stream stream,int size){
  var frame=new byte[size];
  for(int offset=0;offset<size;){
   int read=stream.Read(frame,offset,size-offset);Check(read>0);offset+=read;
  }
  return frame;
 }
 public static void Verify(){
  var sid=System.Security.Principal.WindowsIdentity.GetCurrent().User;
  var acl=new System.IO.Pipes.PipeSecurity();
  acl.SetAccessRuleProtection(true,false);
  acl.AddAccessRule(new System.IO.Pipes.PipeAccessRule(sid,System.IO.Pipes.PipeAccessRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));
  var name="SecLabTest-"+Guid.NewGuid().ToString("N");
  using(var gate=new ReplyGate())
  using(var server=new System.IO.Pipes.NamedPipeServerStream(name,System.IO.Pipes.PipeDirection.InOut,1,System.IO.Pipes.PipeTransmissionMode.Byte,System.IO.Pipes.PipeOptions.Asynchronous,512,512,acl))
  using(var client=new System.IO.Pipes.NamedPipeClientStream(".",name,System.IO.Pipes.PipeDirection.InOut,System.IO.Pipes.PipeOptions.Asynchronous)){
   var pending=server.BeginWaitForConnection(null,null);
   client.Connect(2500);Check(pending.AsyncWaitHandle.WaitOne(2500));server.EndWaitForConnection(pending);
   uint pid;var mine=Process.GetCurrentProcess().Id;
   Check(GetNamedPipeClientProcessId(server.SafePipeHandle,out pid)&&pid==mine);
   Check(GetNamedPipeServerProcessId(client.SafePipeHandle,out pid)&&pid==mine);
   Check(server.GetAccessControl().GetAccessRules(true,true,typeof(System.Security.Principal.SecurityIdentifier)).Count==1);
   server.Write(gate.Challenge(),0,32);
   var frame=new byte[129];Encoding.ASCII.GetBytes("SL35").CopyTo(frame,0);
   Receive(client,32).CopyTo(frame,4);frame[109]=1;client.Write(frame,0,129);
   gate.Accept(Receive(server,129));
   try{gate.Accept(frame);throw new InvalidOperationException();}catch(FormatException){}
   using(var next=new ReplyGate()){try{next.Accept(frame);throw new InvalidOperationException();}catch(FormatException){}}
  }
 }
}







