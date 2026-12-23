// Read-only user-mode adapter for the exact three reviewed Go executables.
// Build-time product code; no environment, arbitrary executable, or arbitrary argv interface.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

internal static class HubOptionalRead {
 const int Invalid=10,Placement=11,Changed=12,Missing=13,Denied=14,Probe=15,Elevated=16;
#if PRIVATE_NBEAT_CAPACITY
 const string CapacityPreviewDigest="5350c1f253ec4ac3bf6406cfb54249688d17956df3aa28a37a3ca27069098f98";
 static readonly Dictionary<string,string> Pins=new Dictionary<string,string>(StringComparer.Ordinal) { {"nbeat",CapacityPreviewDigest} };
#else
 static readonly Dictionary<string,string> Pins=new Dictionary<string,string>(StringComparer.Ordinal) {
  {"pscope","e64c6dd1271864d6701d5c2bc9a7b6c02513f1b8c3366875524963a3a42d691f"},
  {"nbeat","6695c4b64bf76d63e9e1a168ef9b6595a0c291c90e0855c9febce1c1f401bcfe"},
  {"wkeep","c90de639dcf22d43f509b43cbdfe91329864a88c8086caf5cf592c11d18d9d59"}
 };
#endif
 sealed class Rejected : Exception { public readonly int Code; public Rejected(int code){Code=code;} }
 static void Require(bool ok,int code=Placement){if(!ok)throw new Rejected(code);}
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
 static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
 static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint size,uint flags);
 [StructLayout(LayoutKind.Sequential)] struct Info {public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;public uint Volume,High,Low,Links,IndexHigh,IndexLow;}
 [DllImport("kernel32",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
 [DllImport("advapi32",SetLastError=true)] static extern bool GetTokenInformation(IntPtr h,int cls,out int val,int size,out int returned);
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)] static extern uint GetFileAttributesW(string p);
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct StreamData {public long Size;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=296)] public string Name;}
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)] static extern IntPtr FindFirstStreamW(string path,int info,out StreamData data,uint flags);
 [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)] static extern bool FindNextStreamW(IntPtr search,out StreamData data);
 [DllImport("kernel32",SetLastError=true)] static extern bool FindClose(IntPtr search);
 static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
 static bool Below(string item,string root){return item.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase);}
 static string Normalize(string p){
  Require(!String.IsNullOrWhiteSpace(p)&&p.Length<=240&&Regex.IsMatch(p,@"\A[A-Za-z]:\\")&&!p.Substring(2).Contains(":")&&p.IndexOfAny(new[]{'/', '"','*','?','<','>','|'})<0,Invalid);
  Require(Same(Path.GetFullPath(p),p)&&p.Substring(3).Split('\\').All(x=>x.Length!=0&&x.TrimEnd(' ','.')==x&&!x.Any(Char.IsControl)),Invalid);
  return p;
 }
 static readonly StringComparer CI=StringComparer.OrdinalIgnoreCase;
 static void Ascend(string path,List<string> dirs){
  var list=new List<string>(); for(var d=new DirectoryInfo(path);d!=null;d=d.Parent)list.Add(d.FullName);
  list.Reverse();dirs.AddRange(list);
 }
 static SafeFileHandle Hold(string path,bool dir){
  uint access=dir?0x20080u:0x80000000u;
  var h=CreateFileW(path,access,dir?3u:1u,IntPtr.Zero,3,0x00200000u|(dir?0x02000000u:0u),IntPtr.Zero);
  if(h.IsInvalid){int e=Marshal.GetLastWin32Error();h.Dispose();throw new Rejected(e==2||e==3?Missing:Placement);}
  try {
   Info i;var sb=new StringBuilder(1024);uint len=GetFinalPathNameByHandleW(h,sb,1024,0);
   Require(len>0 && len<1024 && Same(sb.ToString(),@"\\?\"+path));
   Require(GetFileInformationByHandle(h,out i) && (i.Attr & (0x400u|0x1000u))==0 && ((i.Attr&16u)!=0)==dir);
   if(!dir)Require(i.Links==1&&i.High==0&&i.Low>0&&i.Low<16*1024*1024);
   return h;
  } catch {h.Dispose();throw;}
 }
 static bool OwnerAllowed(SecurityIdentifier s,string user){
  return s!=null&&(s.Value==user||s.IsWellKnown(WellKnownSidType.LocalSystemSid)||s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
 }
 static void StableAcl(string p,bool dir,string user,bool volumeRoot){
  FileSystemSecurity sec=dir?(FileSystemSecurity)Directory.GetAccessControl(p):File.GetAccessControl(p);
  var d=new RawSecurityDescriptor(sec.GetSecurityDescriptorBinaryForm(),0);
  Require(OwnerAllowed(d.Owner,user)&&d.DiscretionaryAcl!=null);
  foreach(GenericAce a in d.DiscretionaryAcl){
   if((a.AceFlags&AceFlags.InheritOnly)!=0)continue;
   var standard=a as CommonAce;Require(standard!=null&&!standard.IsCallback);
   if(standard.AceQualifier==AceQualifier.AccessDenied)continue;
   Require(standard.AceQualifier==AceQualifier.AccessAllowed);
   if(OwnerAllowed(standard.SecurityIdentifier,user))continue;
   uint m=unchecked((uint)standard.AccessMask);
   // Root can allow creating siblings; its existing volume root is not renamable.
   // For every directory below it reject any third-party file/child/attribute/ACL mutation.
   uint unsafeBits=volumeRoot?0x500c0040u:0x500D0156u;
   Require((m&unsafeBits)==0);
  }
 }
 static void Streams(string p){
  StreamData s;IntPtr search=FindFirstStreamW(p,0,out s,0);
  Require(search!=new IntPtr(-1),Denied);
  try {do {Require(Same(s.Name,"::$DATA"),Denied);}while(FindNextStreamW(search,out s));
   Require(Marshal.GetLastWin32Error()==38,Denied);
  }finally{FindClose(search);}
 }
 static void PackageOnly(string path,string exe){
  var allowed=new HashSet<string>(new[]{exe,"BUILD.json","LICENSE","LICENSE-Go.txt","NOTICE","PATENTS-Go.txt","README-source.md","START-HERE.md"},CI);
  foreach(var f in Directory.EnumerateFileSystemEntries(path)){Require(allowed.Remove(Path.GetFileName(f)));}
 }
 static string ReadReport(StreamReader r){var buf=new char[8193];int n=0,k;while(n<buf.Length&&(k=r.Read(buf,n,buf.Length-n))!=0)n+=k;Require(n<buf.Length,Probe);return new string(buf,0,n);}
 static string Quote(string s){return "\""+s+"\"";}
 public static int Main(string[] a) {
  var held=new List<SafeFileHandle>();
  try{
   Require(Environment.Is64BitProcess&&a.Length>=2&&Pins.ContainsKey(a[0])&&a.Length==(a[0]=="nbeat"?4:2),Invalid);
   string name=a[0], dir=Normalize(a[1]), exe=name+".exe", file=Path.Combine(dir,exe);
   var who=WindowsIdentity.GetCurrent();int elevated,sz;
   Require(GetTokenInformation(who.Token,20,out elevated,4,out sz)&&elevated==0&&
    !new WindowsPrincipal(who).IsInRole(WindowsBuiltInRole.Administrator)&&!who.IsSystem,Elevated);
   string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   Require(!String.IsNullOrEmpty(home)&&Below(dir,home));
   string volume=Path.GetPathRoot(dir); var drive=new DriveInfo(volume);
   Require(drive.DriveType==DriveType.Fixed&&Same(drive.DriveFormat,"NTFS"));
   string capacity=null;
   if(name=="nbeat"){
    capacity=Normalize(a[2]);Require((Same(capacity,home)||Below(capacity,home))&&Regex.IsMatch(a[3],@"\A[0-9a-f]{32}\z"),Invalid);
   }
   var dirs=new List<string>();Ascend(dir,dirs);if(capacity!=null)Ascend(capacity,dirs);
   foreach(string p in dirs.Distinct(CI)){held.Add(Hold(p,true));StableAcl(p,true,who.User.Value,Same(p,volume));}
   PackageOnly(dir,exe);
   var bin=Hold(file,false);held.Add(bin);StableAcl(file,false,who.User.Value,false);Streams(file);
   using(var fin=new FileStream(bin,FileAccess.Read))using(var sha=SHA256.Create()){
    string hex=BitConverter.ToString(sha.ComputeHash(fin)).Replace("-","").ToLowerInvariant();
    Require(hex==Pins[name],Changed);
    var info=new ProcessStartInfo(file,name=="wkeep"?"status --json":name=="pscope"?"status":"--scope-ref "+a[3]+" --ttl 30 "+Quote(capacity));
    info.UseShellExecute=false;info.CreateNoWindow=true;info.WorkingDirectory=Environment.SystemDirectory;
    info.RedirectStandardOutput=true;info.RedirectStandardError=true;info.RedirectStandardInput=true;
    info.EnvironmentVariables.Clear();string windows=Directory.GetParent(Environment.SystemDirectory).FullName;info.EnvironmentVariables["SystemRoot"]=windows;
    using(var proc=Process.Start(info)){
     Require(proc!=null,Probe);proc.StandardInput.Close();
     var output=Task.Run(()=>ReadReport(proc.StandardOutput));var err=Task.Run(()=>ReadReport(proc.StandardError));
     try {
      Require(proc.WaitForExit(3500),Probe);Require(Task.WaitAll(new Task[]{output,err},500),Probe);
      Require(proc.ExitCode==0&&err.Result=="",Probe);Console.Write(output.Result);return 0;
     }finally{if(!proc.HasExited){proc.Kill();proc.WaitForExit(1000);}}
    }
   }
  }catch(Rejected r){return r.Code;}catch(System.ComponentModel.Win32Exception){return Denied;}
   catch{return Probe;}finally{for(int i=held.Count-1;i>=0;i--)held[i].Dispose();}
 }
}
