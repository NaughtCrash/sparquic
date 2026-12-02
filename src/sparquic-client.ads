pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

package Sparquic.Client is
   type Client_Context is record
      Server_Peer      : Endpoint := Null_Endpoint;
      Packets_Sent     : U64      := 0;
      Packets_Received : U64      := 0;
      Mismatched_Peers : U64      := 0;
   end record;

   procedure Initialize
     (Ctx         : out Client_Context;
      Server_Addr : IP_Address;
      Server_Port : Port_Number)
   with
     Post => Ctx =
       (Server_Peer      => (Addr => Server_Addr, Port => Server_Port),
        Packets_Sent     => 0,
        Packets_Received => 0,
        Mismatched_Peers => 0);

   --  Platinum Contract_Cases: byte-exact string-to-datagram conversion.
   procedure Build_Datagram
     (Text   : String;
      Result : out Datagram;
      Status : out Status_Code)
   with
     Contract_Cases =>
       (Text'Length <= Max_Datagram_Size =>
          Status = Ok
          and then Matches_String (Result, Text),
        others =>
          Status = Buffer_Too_Small
          and then Result = Empty_Datagram);

   procedure Record_Sent (Ctx : in out Client_Context) with
     Post => Ctx =
       (Ctx'Old with delta Packets_Sent => Saturating_Add (Ctx'Old.Packets_Sent, 1));

   --  Platinum Contract_Cases + frame conditions on reply validation.
   procedure Validate_Reply
     (Ctx      : in out Client_Context;
      From     : Endpoint;
      Reply    : Datagram;
      Expected : Datagram;
      Valid    : out Boolean)
   with
     Contract_Cases =>
       (From /= Ctx.Server_Peer =>
          not Valid
          and then Ctx =
            (Ctx'Old with delta
               Mismatched_Peers => Saturating_Add (Ctx'Old.Mismatched_Peers, 1)),
        others =>
          Valid = Datagrams_Equal (Reply, Expected)
          and then Ctx =
            (Ctx'Old with delta
               Packets_Received => Saturating_Add (Ctx'Old.Packets_Received, 1)));

end Sparquic.Client;
