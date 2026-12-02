with Ada.Command_Line;
with Test_Runner;
with Test_Packet;
with Test_Session;
with Test_Server_Client;
with Test_Transport;
with Test_QUIC_Modules;
with Test_QUIC_Crypto;
with Test_QUIC_Handshake;
with Test_Stream_Recovery;
with Test_HTTP3_QPACK;

procedure Run_All_Tests is
begin
   Test_Packet.Run;
   Test_Session.Run;
   Test_Server_Client.Run;
   Test_Transport.Run;
   Test_QUIC_Modules.Run;
   Test_QUIC_Crypto.Run;
   Test_QUIC_Handshake.Run;
   Test_Stream_Recovery.Run;
   Test_HTTP3_QPACK.Run;

   Test_Runner.Print_Summary;

   if Test_Runner.All_Passed then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Success);
   else
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Run_All_Tests;
