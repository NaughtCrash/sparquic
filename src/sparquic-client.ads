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
     Global  => null,
     Depends => (Ctx => (Server_Addr, Server_Port)),
     Post    => Ctx =
       (Server_Peer      => (Addr => Server_Addr, Port => Server_Port),
        Packets_Sent     => 0,
        Packets_Received => 0,
        Mismatched_Peers => 0);

   --  Platinum Contract_Cases: byte-exact string-to-datagram conversion
   --  with zeroed unused tail on success and Empty_Datagram on overflow.
   procedure Build_Datagram
     (Text   : String;
      Result : out Datagram;
      Status : out Status_Code)
   with
     Global         => null,
     Depends        => ((Result, Status) => Text),
     Contract_Cases =>
       (Text'Length <= Max_Datagram_Size =>
          Status = Ok
          and then Result.Length = Text'Length
          and then Matches_String (Result, Text)
          and then Has_Zero_Unused_Tail (Result),
        others =>
          Status = Buffer_Too_Small
          and then Result = Empty_Datagram);

   procedure Record_Sent (Ctx : in out Client_Context) with
     Global  => null,
     Depends => (Ctx => Ctx),
     Post    => Ctx =
       (Ctx'Old with delta Packets_Sent => Saturating_Add (Ctx'Old.Packets_Sent, 1));

   --  Platinum Contract_Cases + frame conditions on reply validation:
   --    1. Mismatched peer: increments Mismatched_Peers (saturating), preserves all else.
   --    2. Expected peer, mismatched payload: Valid = False, increments Packets_Received.
   --    3. Expected peer, matching payload: Valid = True, increments Packets_Received.
   procedure Validate_Reply
     (Ctx      : in out Client_Context;
      From     : Endpoint;
      Reply    : Datagram;
      Expected : Datagram;
      Valid    : out Boolean)
   with
     Global         => null,
     Depends        => (Ctx   => (Ctx, From),
                        Valid => (Ctx, From, Reply, Expected)),
     Post           => Ctx.Server_Peer = Ctx'Old.Server_Peer
       and then Ctx.Packets_Sent = Ctx'Old.Packets_Sent,
     Contract_Cases =>
       (From /= Ctx.Server_Peer =>
          not Valid
          and then Ctx.Mismatched_Peers = Saturating_Add (Ctx'Old.Mismatched_Peers, 1)
          and then Ctx.Packets_Received = Ctx'Old.Packets_Received,
        From = Ctx.Server_Peer and then not Datagrams_Equal (Reply, Expected) =>
          not Valid
          and then Ctx.Packets_Received = Saturating_Add (Ctx'Old.Packets_Received, 1)
          and then Ctx.Mismatched_Peers = Ctx'Old.Mismatched_Peers,
        From = Ctx.Server_Peer and then Datagrams_Equal (Reply, Expected) =>
          Valid
          and then Ctx.Packets_Received = Saturating_Add (Ctx'Old.Packets_Received, 1)
          and then Ctx.Mismatched_Peers = Ctx'Old.Mismatched_Peers);

end Sparquic.Client;
