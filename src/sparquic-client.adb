pragma SPARK_Mode (On);

package body Sparquic.Client is

   procedure Initialize
     (Ctx         : out Client_Context;
      Server_Addr : IP_Address;
      Server_Port : Port_Number)
   is
   begin
      Ctx :=
        (Server_Peer      => (Addr => Server_Addr, Port => Server_Port),
         Packets_Sent     => 0,
         Packets_Received => 0,
         Mismatched_Peers => 0);
   end Initialize;

   procedure Build_Datagram
     (Text   : String;
      Result : out Datagram;
      Status : out Status_Code)
   is
   begin
      Result := Empty_Datagram;

      if Text'Length > Max_Datagram_Size then
         Status := Buffer_Too_Small;
         return;
      end if;

      Result.Length := Text'Length;
      for I in 0 .. Text'Length - 1 loop
         pragma Loop_Invariant (Result.Length = Text'Length);
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              Result.Data (1 + J) = Byte (Character'Pos (Text (Text'First + J))));
         pragma Loop_Invariant
           (for all J in Result.Length + 1 .. Max_Datagram_Size =>
              Result.Data (J) = 0);
         Result.Data (1 + I) := Byte (Character'Pos (Text (Text'First + I)));
      end loop;

      Status := Ok;
   end Build_Datagram;

   procedure Record_Sent (Ctx : in out Client_Context) is
   begin
      Ctx.Packets_Sent := Saturating_Add (Ctx.Packets_Sent, 1);
   end Record_Sent;

   procedure Validate_Reply
     (Ctx      : in out Client_Context;
      From     : Endpoint;
      Reply    : Datagram;
      Expected : Datagram;
      Valid    : out Boolean)
   is
   begin
      if From /= Ctx.Server_Peer then
         Ctx.Mismatched_Peers := Saturating_Add (Ctx.Mismatched_Peers, 1);
         Valid := False;
         return;
      end if;

      Ctx.Packets_Received := Saturating_Add (Ctx.Packets_Received, 1);
      Valid := Datagrams_Equal (Reply, Expected);
   end Validate_Reply;

end Sparquic.Client;
