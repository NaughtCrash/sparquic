pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;

--  Application & Server Deployment Policy Configuration.
--  Strictly separated from immutable RFC 9000/9001/9002 wire invariants in
--  Sparquic.Protocol_Config. Every server policy field is checked against
--  protocol bounds via Is_Valid_Server_Config.
package Sparquic.App_Config is

   --  =========================================================================
   --  1. Fixed Implementation Capacity / Buffer Sizing Limits
   --  =========================================================================
   --  Intentional resource & overcommit policies:
   --  * Stream slots: Initial_Max_Streams_Bidi and Initial_Max_Streams_Uni are
   --    bounded by App_Max_Streams_Per_Conn (32) so advertised initial concurrency
   --    never exceeds per-connection stream table capacity; cumulative stream
   --    credit slides via MAX_STREAMS as closed streams release slots.
   --  * Flow-control overcommit: Initial_Max_Data (default 4 MiB) and
   --    Initial_Max_Stream_Data (default 512 KiB) may exceed the resident per-stream
   --    reassembly window App_Stream_Buffer_Size (68 KiB). Contiguous consumption
   --    slides the active buffer window; out-of-window offsets beyond
   --    Rx_Consumed + App_Stream_Buffer_Size are bounded/dropped cleanly without
   --    buffer overflow while peer retransmission recovers them after window advance.
   --  * Handshake pool: App_Handshake_Pool_Size (1,024) caps concurrent in-flight
   --    handshakes per shard; Retry_HS_Threshold (<= 1,024) triggers stateless
   --    RFC 9000 §8.1 Retry address validation before exhausting handshake slots,
   --    (<= 16,896 per shard, keeping static .bss < 2 GiB) triggers CONNECTION_REFUSED.
   App_Max_Connections           : constant := 16_896;
   App_Handshake_Pool_Size       : constant := 1_024;
   App_Max_Streams_Per_Conn      : constant := 32;
   App_Stream_Buffer_Size        : constant := 69632;
   App_Max_Stream_Ranges         : constant := 4;
   App_Max_Retx_Entries          : constant := 64;
   App_Max_Streams_Per_Packet    : constant := 16;
   App_Max_Tracked_Packets       : constant := 128;
   App_Max_Extra_Ack_Ranges      : constant := 8;
   App_Max_Token_Length          : constant := 64;
   App_Max_Transcript_Size       : constant := 8192;
   App_Max_Cert_Size             : constant := 3600;
   App_Max_RTT_Ms                : constant U64 := 60_000;
   App_Max_Datagram_Payload      : constant U64 := U64 (Max_Datagram_Size);
   App_Max_Drain_Period_Ms       : constant U64 := 5_000;
   App_Max_Poll_Timeout_Ms       : constant := 1_000;
   App_Max_Handshake_Retries     : constant := 16;

   --  =========================================================================
   --  2. Server Advertised QUIC Policy & Operational Runtime Config Record
   --  =========================================================================
   type Server_App_Config is record
      Bind_Port               : Port_Number := Default_Server_Port;
      Soft_Max_Connections    : Positive    := 10_240;
      Idle_Timeout_Ms         : U64         := 30_000;
      Drain_Period_Ms         : U64         := 1_000;
      Socket_Poll_Timeout_Ms  : Natural     := 5;
      Max_Handshake_Retries   : Natural     := 4;
      Retry_HS_Threshold      : Natural     := 1024;
      --  Flow-control & stream concurrency policy advertised in Transport Parameters
      Initial_Max_Data        : U64         := 4_194_304;
      Initial_Max_Stream_Data : U64         := 524_288;
      Initial_Max_Streams_Bidi : U64        := App_Max_Streams_Per_Conn;
      Initial_Max_Streams_Uni : U64         := App_Max_Streams_Per_Conn;
      Max_UDP_Payload_Size    : U64         := App_Max_Datagram_Payload;
      Ack_Delay_Exponent      : U64         := Protocol_Default_Ack_Delay_Exponent;
      Max_Ack_Delay_Ms        : U64         := Protocol_Default_Max_Ack_Delay_Ms;
      Active_CID_Limit        : U64         := Protocol_Default_Active_CID_Limit;
   end record;

   function Is_Valid_Server_Config (Cfg : Server_App_Config) return Boolean is
     (Cfg.Soft_Max_Connections <= App_Max_Connections
      and then Cfg.Idle_Timeout_Ms <= Protocol_VarInt_Max
      and then Cfg.Drain_Period_Ms <= App_Max_Drain_Period_Ms
      and then Cfg.Socket_Poll_Timeout_Ms <= App_Max_Poll_Timeout_Ms
      and then Cfg.Max_Handshake_Retries <= App_Max_Handshake_Retries
      and then Cfg.Retry_HS_Threshold <= App_Handshake_Pool_Size
      and then Cfg.Initial_Max_Data <= Protocol_VarInt_Max
      and then Cfg.Initial_Max_Stream_Data <= Protocol_VarInt_Max
      and then Cfg.Initial_Max_Streams_Bidi <= App_Max_Streams_Per_Conn
      and then Cfg.Initial_Max_Streams_Uni <= App_Max_Streams_Per_Conn
      and then Is_Valid_Protocol_Max_Streams (Cfg.Initial_Max_Streams_Bidi)
      and then Is_Valid_Protocol_Max_Streams (Cfg.Initial_Max_Streams_Uni)
      and then Is_Valid_Max_UDP_Payload_Size (Cfg.Max_UDP_Payload_Size)
      and then Is_Valid_Ack_Delay_Exponent (Cfg.Ack_Delay_Exponent)
      and then Is_Valid_Max_Ack_Delay_Ms (Cfg.Max_Ack_Delay_Ms)
      and then Is_Valid_Active_CID_Limit (Cfg.Active_CID_Limit))
   with
     Global => null;

   --  Cross-field non-overcommitted deployment profile check (satisfied by defaults;
   --  configs with Intentional Flow-Control or MTU overcommit remain accepted by
   --  Is_Valid_Server_Config while bounded at runtime by App_Max_Datagram_Payload
   --  and App_Stream_Buffer_Size).
   function Is_Well_Proportioned_Config (Cfg : Server_App_Config) return Boolean is
     (Is_Valid_Server_Config (Cfg)
      and then Cfg.Retry_HS_Threshold <= Cfg.Soft_Max_Connections
      and then Cfg.Initial_Max_Stream_Data <= Cfg.Initial_Max_Data
      and then Cfg.Max_UDP_Payload_Size <= App_Max_Datagram_Payload
      and then (Cfg.Idle_Timeout_Ms = 0
                or else Cfg.Max_Ack_Delay_Ms < Cfg.Idle_Timeout_Ms))
   with
     Global => null;

   Default_Server_App_Config : constant Server_App_Config :=
     (Bind_Port                => Default_Server_Port,
      Soft_Max_Connections     => 10_240,
      Idle_Timeout_Ms          => 30_000,
      Drain_Period_Ms          => 1_000,
      Socket_Poll_Timeout_Ms   => 5,
      Max_Handshake_Retries    => 4,
      Retry_HS_Threshold       => 1024,
      Initial_Max_Data         => 4_194_304,
      Initial_Max_Stream_Data  => 524_288,
      Initial_Max_Streams_Bidi => App_Max_Streams_Per_Conn,
      Initial_Max_Streams_Uni  => App_Max_Streams_Per_Conn,
      Max_UDP_Payload_Size     => App_Max_Datagram_Payload,
      Ack_Delay_Exponent       => Protocol_Default_Ack_Delay_Exponent,
      Max_Ack_Delay_Ms         => Protocol_Default_Max_Ack_Delay_Ms,
      Active_CID_Limit         => Protocol_Default_Active_CID_Limit);

   Default_Echo_Prefix : constant String := "QUIC ECHO: ";

   pragma Assert (Is_Valid_Server_Config (Default_Server_App_Config));
   pragma Assert (Is_Well_Proportioned_Config (Default_Server_App_Config));
   pragma Assert (App_Max_Streams_Per_Packet <= App_Max_Streams_Per_Conn);
   pragma Assert (App_Max_Datagram_Payload >= Protocol_Min_UDP_Payload_Size);

end Sparquic.App_Config;
