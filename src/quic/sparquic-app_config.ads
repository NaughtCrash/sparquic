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
   App_Max_Connections           : constant := 16_384;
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
   App_Max_Datagram_Payload      : constant U64 := 1_472;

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
      and then Cfg.Drain_Period_Ms <= 5_000
      and then Cfg.Socket_Poll_Timeout_Ms <= 1_000
      and then Cfg.Max_Handshake_Retries <= 16
      and then Cfg.Retry_HS_Threshold <= 1_024
      and then Cfg.Initial_Max_Data <= Protocol_VarInt_Max
      and then Cfg.Initial_Max_Stream_Data <= Protocol_VarInt_Max
      and then Cfg.Initial_Max_Streams_Bidi <= App_Max_Streams_Per_Conn
      and then Cfg.Initial_Max_Streams_Uni <= App_Max_Streams_Per_Conn
      and then Is_Valid_Protocol_Max_Streams (Cfg.Initial_Max_Streams_Bidi)
      and then Is_Valid_Protocol_Max_Streams (Cfg.Initial_Max_Streams_Uni)
      and then Is_Valid_Max_UDP_Payload_Size (Cfg.Max_UDP_Payload_Size)
      and then Is_Valid_Ack_Delay_Exponent (Cfg.Ack_Delay_Exponent)
      and then Is_Valid_Max_Ack_Delay_Ms (Cfg.Max_Ack_Delay_Ms)
      and then Is_Valid_Active_CID_Limit (Cfg.Active_CID_Limit));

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

end Sparquic.App_Config;
