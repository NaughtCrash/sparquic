pragma SPARK_Mode (On);

with Ada.Text_IO;
with Sparquic.Types;  use Sparquic.Types;
with Sparquic.Packet; use Sparquic.Packet;
with Sparquic.Server; use Sparquic.Server;
with Sparquic.Client; use Sparquic.Client;

--  100% SPARK Platinum in-memory self-test (zero SPARK_Mode => Off in closure).
--  Tests both IPv4 (RFC 768) and IPv6 (RFC 8200) UDP packets & dual-stack peers.
procedure Spark_Self_Test with
  SPARK_Mode => On
is
   Server_Ctx     : Server_Context;
   Client_V4_Ctx  : Client_Context;
   Client_V6_Ctx  : Client_Context;

   Client_V4_Peer : constant Endpoint := (Addr => Loopback_V4_Addr, Port => 51234);
   Server_V4_Peer : constant Endpoint := (Addr => Loopback_V4_Addr, Port => Default_Server_Port);

   Client_V6_Peer : constant Endpoint := (Addr => Loopback_V6_Addr, Port => 51235);
   Server_V6_Peer : constant Endpoint := (Addr => Loopback_V6_Addr, Port => Default_Server_Port);

   Payload     : constant Byte_Array (1 .. 5) := [72, 101, 108, 108, 111]; --  "Hello"
   Wire_Pkt    : Datagram;
   Hdr         : UDP_Header;
   Pay_Off     : Buffer_Index;
   Pay_Len     : Datagram_Length;
   Req         : Datagram;
   Reply       : Datagram;
   Expected    : Datagram;
   Should_Send : Boolean;
   Valid       : Boolean;
   Status      : Status_Code;
   All_Passed  : Boolean := True;
begin
   --  1. Test RFC 768 IPv4 UDP packet encode + checksum + verify
   Encode_UDP_Packet
     (Src_IP     => Client_V4_Peer.Addr,
      Dst_IP     => Server_V4_Peer.Addr,
      Src_Port   => Client_V4_Peer.Port,
      Dst_Port   => Server_V4_Peer.Port,
      Payload    => Payload,
      Out_Packet => Wire_Pkt,
      Status     => Status);

   if Status /= Ok then
      All_Passed := False;
   else
      Verify_UDP_Packet
        (Src_IP         => Client_V4_Peer.Addr,
         Dst_IP         => Server_V4_Peer.Addr,
         Packet         => Wire_Pkt,
         Header         => Hdr,
         Payload_Offset => Pay_Off,
         Payload_Len    => Pay_Len,
         Status         => Status);

      if Status /= Ok
        or else Hdr.Source_Port /= Client_V4_Peer.Port
        or else Hdr.Dest_Port /= Server_V4_Peer.Port
        or else Pay_Len /= Payload'Length
        or else Pay_Off /= UDP_Header_Size + 1
      then
         All_Passed := False;
      end if;
   end if;

   --  2. Test RFC 8200 IPv6 UDP packet encode + mandatory checksum + verify
   Encode_UDP_Packet
     (Src_IP     => Client_V6_Peer.Addr,
      Dst_IP     => Server_V6_Peer.Addr,
      Src_Port   => Client_V6_Peer.Port,
      Dst_Port   => Server_V6_Peer.Port,
      Payload    => Payload,
      Out_Packet => Wire_Pkt,
      Status     => Status);

   if Status /= Ok then
      All_Passed := False;
   else
      Verify_UDP_Packet
        (Src_IP         => Client_V6_Peer.Addr,
         Dst_IP         => Server_V6_Peer.Addr,
         Packet         => Wire_Pkt,
         Header         => Hdr,
         Payload_Offset => Pay_Off,
         Payload_Len    => Pay_Len,
         Status         => Status);

      if Status /= Ok
        or else Hdr.Source_Port /= Client_V6_Peer.Port
        or else Hdr.Dest_Port /= Server_V6_Peer.Port
        or else Pay_Len /= Payload'Length
        or else Pay_Off /= UDP_Header_Size + 1
      then
         All_Passed := False;
      end if;

      --  Verify RFC 8200 Section 8.1: zero checksum MUST be rejected on IPv6
      Wire_Pkt.Data (7) := 0;
      Wire_Pkt.Data (8) := 0;
      Verify_UDP_Packet
        (Src_IP         => Client_V6_Peer.Addr,
         Dst_IP         => Server_V6_Peer.Addr,
         Packet         => Wire_Pkt,
         Header         => Hdr,
         Payload_Offset => Pay_Off,
         Payload_Len    => Pay_Len,
         Status         => Status);
      if Status /= Invalid_Checksum
        or else Pay_Len /= 0
        or else Hdr.Checksum /= 0
        or else Pay_Off /= UDP_Header_Size + 1
      then
         All_Passed := False;
      end if;
   end if;

   --  3. Test dual-stack (IPv4 + IPv6) Server + Client exchanges
   Initialize (Server_Ctx, Loopback_V6_Addr, Default_Server_Port);
   Initialize (Client_V4_Ctx, Loopback_V4_Addr, Default_Server_Port);
   Initialize (Client_V6_Ctx, Loopback_V6_Addr, Default_Server_Port);

   --  IPv4 peer sends PING -> PONG
   Build_Datagram ("PING", Req, Status);
   if Status = Ok then
      Record_Sent (Client_V4_Ctx);
      Handle_Datagram (Server_Ctx, Client_V4_Peer, Req, Reply, Should_Send, Status);
      if Status = Ok and then Should_Send then
         Build_Datagram ("PONG", Expected, Status);
         if Status = Ok then
            Validate_Reply (Client_V4_Ctx, Server_V4_Peer, Reply, Expected, Valid);
            if not Valid then
               All_Passed := False;
            end if;
         else
            All_Passed := False;
         end if;
      else
         All_Passed := False;
      end if;
   else
      All_Passed := False;
   end if;

   --  IPv6 peer sends Hello -> ECHO: Hello
   Build_Datagram ("Hello", Req, Status);
   if Status = Ok then
      Record_Sent (Client_V6_Ctx);
      Handle_Datagram (Server_Ctx, Client_V6_Peer, Req, Reply, Should_Send, Status);
      if Status = Ok and then Should_Send then
         Build_Datagram ("ECHO: Hello", Expected, Status);
         if Status = Ok then
            Validate_Reply (Client_V6_Ctx, Server_V6_Peer, Reply, Expected, Valid);
            if not Valid then
               All_Passed := False;
            end if;
         else
            All_Passed := False;
         end if;
      else
         All_Passed := False;
      end if;
   else
      All_Passed := False;
   end if;

   --  IPv6 peer sends QUIT -> BYE
   Build_Datagram ("QUIT", Req, Status);
   if Status = Ok then
      Record_Sent (Client_V6_Ctx);
      Handle_Datagram (Server_Ctx, Client_V6_Peer, Req, Reply, Should_Send, Status);
      if Status = Ok and then Should_Send and then not Server_Ctx.Running then
         Build_Datagram ("BYE", Expected, Status);
         if Status = Ok then
            Validate_Reply (Client_V6_Ctx, Server_V6_Peer, Reply, Expected, Valid);
            if not Valid then
               All_Passed := False;
            end if;
         else
            All_Passed := False;
         end if;
      else
         All_Passed := False;
      end if;
   else
      All_Passed := False;
   end if;

   if All_Passed
     and then Client_V4_Ctx.Packets_Sent = 1
     and then Client_V4_Ctx.Packets_Received = 1
     and then Client_V6_Ctx.Packets_Sent = 2
     and then Client_V6_Ctx.Packets_Received = 2
     and then Server_Ctx.Sessions.Count = 2
     and then Server_Ctx.Total_Requests = 3
     and then Server_Ctx.Total_Replies = 3
   then
      Ada.Text_IO.Put_Line ("PASS: All 100% SPARK Platinum IPv4/IPv6 UDP self-tests succeeded.");
   else
      Ada.Text_IO.Put_Line ("FAIL: One or more SPARK UDP self-tests failed.");
   end if;
end Spark_Self_Test;
