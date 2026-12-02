pragma SPARK_Mode (On);

with Ada.Text_IO;
with Sparquic.Types;     use Sparquic.Types;
with Sparquic.Server;    use Sparquic.Server;
with Sparquic.Transport; use Sparquic.Transport;

procedure UDP_Server_Main with
  SPARK_Mode => On
is
   Use_IPv6     : constant Boolean := CLI_Use_IPv6;

   Bind_Addr    : constant IP_Address :=
     (if Use_IPv6 then Loopback_V6_Addr else Loopback_V4_Addr);

   Ctx          : Server_Context;
   Peer         : Endpoint;
   Request      : Datagram;
   Reply        : Datagram;
   Should_Reply : Boolean;
   Status       : Status_Code;
   Send_Status  : Status_Code;

   procedure Put_Datagram (Label : String; D : Datagram) is
      Line : String (1 .. Max_Datagram_Size) := [others => ' '];
   begin
      for I in 1 .. D.Length loop
         if D.Data (I) >= 32 and then D.Data (I) <= 126 then
            Line (I) := Character'Val (D.Data (I));
         else
            Line (I) := '.';
         end if;
      end loop;
      Ada.Text_IO.Put_Line (Label & Line (1 .. D.Length));
   end Put_Datagram;

begin
   Initialize (Ctx, Bind_Addr, Default_Server_Port);
   Bind (Bind_Addr, Default_Server_Port, Status);

   if Status /= Ok then
      Ada.Text_IO.Put_Line ("Failed to bind UDP server");
      return;
   end if;

   if Use_IPv6 then
      Ada.Text_IO.Put_Line ("SPARK UDP server listening on [::1]:4433 (send QUIT to stop)");
   else
      Ada.Text_IO.Put_Line ("SPARK UDP server listening on 127.0.0.1:4433 (send QUIT to stop)");
   end if;

   while Ctx.Running loop
      pragma Loop_Invariant (Is_Valid (Ctx));

      Receive_From (Peer, Request, Timeout_Ms => 1000, Status => Status);
      if Status = Ok then
         Put_Datagram ("RX: ", Request);
         Handle_Datagram (Ctx, Peer, Request, Reply, Should_Reply, Status);
         if Status = Ok and then Should_Reply and then Reply.Length > 0 then
            Send_To (Peer, Reply, Send_Status);
            if Send_Status = Ok then
               Put_Datagram ("TX: ", Reply);
            else
               Ada.Text_IO.Put_Line ("Failed to send reply");
            end if;
         end if;
      end if;
   end loop;

   Close;
   Ada.Text_IO.Put_Line ("SPARK UDP server stopped cleanly.");
end UDP_Server_Main;
