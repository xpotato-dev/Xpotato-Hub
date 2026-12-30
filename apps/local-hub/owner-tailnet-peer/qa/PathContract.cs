using System;
using HubOwnerLocalApi;
internal static class PathContract {
 static bool Reject(params string[] a){try{Program.PathFor(a);return false;}catch(InvalidOperationException){return true;}}
 public static int Main(){
  bool a=Program.PathFor(new[]{"status"})=="localapi/v0/status?peers=false"
    && Program.PathFor(new[]{"whois","100.77.3.9","49201"})=="localapi/v0/whois?proto=tcp&addr=100.77.3.9%3A49201"
    && Program.PathFor(new[]{"whois","fd7a:115c:a1e0::42","49101"})=="localapi/v0/whois?proto=tcp&addr=%5Bfd7a%3A115c%3Aa1e0%3A%3A42%5D%3A49101"
    && Reject("cert")&&Reject("status","--peers")&&Reject("whois","127.0.0.1","1000")&&Reject("whois","localhost","49201")
    && Reject("whois","100.77.3.9","0") && Reject("whois","100.77.3.9","65536") && Reject("whois","100.77.3.9","0080")
    && Reject("whois","100.77.3.9","80","udp");
  Console.WriteLine(a?"PASS 11 path checks; no LocalAPI call":"FAIL");return a?0:1;
 }
}