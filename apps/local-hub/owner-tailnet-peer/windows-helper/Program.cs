using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace HubOwnerLocalApi {
 internal static class Program {
  private const string ServicePipe = @"ProtectedPrefix\Administrators\Tailscale\tailscaled";
  private static readonly Uri Origin = new Uri("http://local-tailscaled.sock/");
  private static async Task<Stream> Connect(SocketsHttpConnectionContext c, CancellationToken ct) {
   if (!String.Equals(c.DnsEndPoint.Host,"local-tailscaled.sock",StringComparison.Ordinal)||c.DnsEndPoint.Port!=80) throw new InvalidOperationException();
   var s=new NamedPipeClientStream(".",ServicePipe,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification);
   try{await s.ConnectAsync(ct);return s;}catch{s.Dispose();throw;}
  }
  private static void Fields(Utf8JsonWriter w,JsonElement source,string[] names){
   w.WriteStartObject();foreach(string k in names){JsonElement v;if(source.TryGetProperty(k,out v)){w.WritePropertyName(k);v.WriteTo(w);}}w.WriteEndObject();
  }
  private static void Sub(Utf8JsonWriter w,JsonElement root,string name,string[] fields){
   w.WritePropertyName(name);Fields(w,root.GetProperty(name),fields);
  }
  internal static string PathFor(string[] args){
   if(args.Length==1&&args[0]=="status")return "localapi/v0/status?peers=false";
   if(args.Length!=3||args[0]!="whois")throw new InvalidOperationException();
   IPAddress ip;int port;
   if(!IPAddress.TryParse(args[1],out ip)||ip.ToString()!=args[1]||args[1].Contains("%")||
    !int.TryParse(args[2],out port)||port<1||port>65535||port.ToString(System.Globalization.CultureInfo.InvariantCulture)!=args[2])throw new InvalidOperationException();
   bool v6=ip.AddressFamily==AddressFamily.InterNetworkV6;byte[] b=ip.GetAddressBytes();
   if(v6?!(b[0]==0xfd&&b[1]==0x7a&&b[2]==0x11&&b[3]==0x5c&&b[4]==0xa1&&b[5]==0xe0):!(b[0]==100&&b[1]>=64&&b[1]<=127))throw new InvalidOperationException();
   string tuple=(v6?"["+ip.ToString()+"]":ip.ToString())+":"+args[2];
   return "localapi/v0/whois?proto=tcp&addr="+Uri.EscapeDataString(tuple);
  }
  private static async Task<int> Run(string[] args){
   string path=PathFor(args);
   using(var ctl=new CancellationTokenSource(1000))
   using(var handler=new SocketsHttpHandler {AllowAutoRedirect=false,UseProxy=false,UseCookies=false,MaxResponseHeadersLength=16})
   {
    handler.ConnectCallback=(ctx,ct)=>new ValueTask<Stream>(Connect(ctx,ct));
    using(var hc=new HttpClient(handler){MaxResponseContentBufferSize=262144})
    using(var result=await hc.GetAsync(new Uri(Origin,path),ctl.Token)){
     if(result.StatusCode!=HttpStatusCode.OK||result.Content.Headers.ContentType==null||
        result.Content.Headers.ContentType.MediaType!="application/json"||result.Content.Headers.ContentEncoding.Count!=0)return 2;
     using(var doc=JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(ctl.Token)))
     using(var mem=new MemoryStream()){
      JsonElement x=doc.RootElement;
      using(var w=new Utf8JsonWriter(mem)){
       w.WriteStartObject();if(args[0]=="status"){
        foreach(string k in new[]{"TUN","BackendState"}){w.WritePropertyName(k);x.GetProperty(k).WriteTo(w);}
        Sub(w,x,"CurrentTailnet",new[]{"StableID"});Sub(w,x,"Self",new[]{"ID","Online","DNSName","TailscaleIPs","Expired","KeyExpiry"});
       }else{
        Sub(w,x,"Node",new[]{"StableID","User","Addresses","Expired","KeyExpiry","MachineAuthorized","UnsignedPeerAPIOnly","IsWireGuardOnly","IsJailed","Sharer","Tags"});
        Sub(w,x,"UserProfile",new[]{"ID"});
       }w.WriteEndObject();
      }
      byte[] data=mem.ToArray();if(data.Length>8192)return 2;
      using(var o=Console.OpenStandardOutput()){o.Write(data,0,data.Length);}
     }
    }
   }return 0;
  }
  public static int Main(string[] args){try{return Run(args).GetAwaiter().GetResult();}catch{return 2;}}
 }
}
