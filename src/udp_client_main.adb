pragma SPARK_Mode (On);

with Ada.Text_IO;
with Sparquic.Types;     use Sparquic.Types;
with Sparquic.Client;    use Sparquic.Client;
with Sparquic.Transport; use Sparquic.Transport;

procedure UDP_Client_Main with
  SPARK_Mode => On
is
   Use_IPv6    : constant Boolean := CLI_Use_IPv6;

   Server_Addr : constant IP_Address :=
     (if Use_IPv6 then Loopback_V6_Addr else Loopback_V4_Addr);

   Ctx         : Client_Context;
   Status      : Status_Code;

   procedure Exchange (Msg : String; Expected_Reply : String; All_Ok : in out Boolean) is
      Req      : Datagram;
      Expected : Datagram;
      Reply    : Datagram;
      From     : Endpoint;
      Valid    : Boolean;
      St       : Status_Code;
   begin
      Build_Datagram (Msg, Req, St);
      if St /= Ok or else Req.Length = 0 then
         All_Ok := False;
         return;
      end if;

      Build_Datagram (Expected_Reply, Expected, St);
      if St /= Ok then
         All_Ok := False;
         return;
      end if;

      Send_To (Ctx.Server_Peer, Req, St);
      if St /= Ok then
         Ada.Text_IO.Put_Line ("Send failed for: " & Msg);
         All_Ok := False;
         return;
      end if;
      Record_Sent (Ctx);

      Receive_From (From, Reply, Timeout_Ms => 2000, Status => St);
      if St /= Ok then
         Ada.Text_IO.Put_Line ("Timeout/error waiting for reply to: " & Msg);
         All_Ok := False;
         return;
      end if;

      Validate_Reply (Ctx, From, Reply, Expected, Valid);
      if Valid then
         Ada.Text_IO.Put_Line ("OK: " & Msg & " -> " & Expected_Reply);
      else
         Ada.Text_IO.Put_Line ("MISMATCH for: " & Msg);
         All_Ok := False;
      end if;
   end Exchange;

   All_Ok : Boolean := True;
begin
   Initialize (Ctx, Server_Addr, Default_Server_Port);
   Open_Client (Server_Addr.Family, Status);

   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to open UDP client socket");
      return;
   end if;

   Exchange ("PING", "PONG", All_Ok);
   Exchange ("Hello SPARK UDP", "ECHO: Hello SPARK UDP", All_Ok);
   Exchange ("QUIT", "BYE", All_Ok);

   Close;

   if All_Ok
     and then Ctx.Packets_Sent = 3
     and then Ctx.Packets_Received = 3
     and then Ctx.Mismatched_Peers = 0
   then
      Ada.Text_IO.Put_Line ("All UDP client exchanges succeeded.");
   else
      Ada.Text_IO.Put_Line ("One or more UDP client exchanges failed.");
   end if;
end UDP_Client_Main;
