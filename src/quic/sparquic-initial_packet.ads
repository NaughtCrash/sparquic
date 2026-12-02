pragma SPARK_Mode (On);

with Sparquic.Types;         use Sparquic.Types;
with Sparquic.Header;        use Sparquic.Header;
with Sparquic.Packet_Number; use Sparquic.Packet_Number;
with Sparquic.Crypto;        use Sparquic.Crypto;
with Sparquic.App_Config;    use Sparquic.App_Config;

--  Pluggable QUIC module: RFC 9000 Section 17.2.2 + RFC 9001 Section 5
--  Full Protected QUIC v1 Initial Packet Builder & Parser.
package Sparquic.Initial_Packet is
   Max_Token_Length : constant := App_Max_Token_Length;

   subtype Token_Length is Natural  range 0 .. Max_Token_Length;
   subtype Token_Buffer is Byte_Array (1 .. Max_Token_Length);

   type Initial_Token is record
      Length : Token_Length := 0;
      Data   : Token_Buffer := [others => 0];
   end record;

   Empty_Token : constant Initial_Token :=
     (Length => 0,
      Data   => [others => 0]);

   type Parsed_Initial is record
      Header        : Long_Header_Info    := Empty_Long_Header;
      Token         : Initial_Token       := Empty_Token;
      Packet_Number : Packet_Number_Value := 0;
      PN_Len        : PN_Length           := 1;
      Payload       : Datagram            := Empty_Datagram;
      Packet_Bytes  : Datagram_Length     := 0; --  Total bytes consumed from datagram
   end record;

   Empty_Parsed_Initial : constant Parsed_Initial :=
     (Header        => Empty_Long_Header,
      Token         => Empty_Token,
      Packet_Number => 0,
      PN_Len        => 1,
      Payload       => Empty_Datagram,
      Packet_Bytes  => 0);

   --  Build a complete protected QUIC v1 Initial packet (with optional RFC 9000
   --  Section 14.1 padding to >= 1200 bytes) sealed & header-protected with Keys.
   procedure Build_Protected_Initial
     (DCID         : Connection_ID;
      SCID         : Connection_ID;
      Token        : Initial_Token;
      PN           : Packet_Number_Value;
      PN_Len       : PN_Length;
      Plain_Frames : Byte_Array;
      Keys         : QUIC_Keys;
      Pad_To_1200  : Boolean;
      Out_Packet   : out Datagram;
      Status       : out Status_Code;
      Version      : U32 := QUIC_Version_1)
   with
     Pre  => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then
          Out_Packet.Length >= 27
          and then (if Pad_To_1200 then Out_Packet.Length >= Min_QUIC_Initial_Size)
        else
          Out_Packet = Empty_Datagram);

   --  Parse, unprotect header, decrypt, and authenticate a QUIC v1 Initial packet
   --  from Wire (1 .. Wire.Length) using Keys.
   procedure Parse_Protected_Initial
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Initial;
      Status      : out Status_Code)
   with
     Post =>
       (if Status = Ok then
          Result.Header.Packet_Type = Initial
          and then Result.Packet_Bytes >= 27
          and then Result.Packet_Bytes <= Wire.Length
        else
          Result = Empty_Parsed_Initial);

   subtype Retry_Secret_Key is Byte_Array (1 .. 32);

   --  Create a stateless HMAC-SHA256 authenticated Retry Token binding
   --  (Client_Peer, Retry_SCID, Original_DCID, Issued_Sec) in 1 + ODCID.Length + 24 bytes.
   procedure Build_Retry_Token
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Out_Token     : out Initial_Token;
      Issued_Sec    : U64 := 0)
   with
     Post => Out_Token.Length = 25 + Original_DCID.Length;

   --  Verify a Retry Token from a client's second Initial packet in constant time,
   --  enforce TTL expiry (Now_Sec - Issued_Sec <= Max_Age_Sec), and recover Original_DCID.
   procedure Verify_Retry_Token
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      In_Token      : Initial_Token;
      Original_DCID : out Connection_ID;
      Valid         : out Boolean;
      Now_Sec       : U64 := 0;
      Max_Age_Sec   : U64 := 30);

   --  RFC 9000 Section 17.2.5 / RFC 9369 3.3.3:
   --  Build a Retry packet with a 16-byte AES-128-GCM Retry Integrity Tag.
   procedure Build_Retry_Packet
     (Original_DCID : Connection_ID;
      Client_SCID   : Connection_ID;
      Retry_SCID    : Connection_ID;
      Token         : Initial_Token;
      Out_Packet    : out Datagram;
      Status        : out Status_Code;
      Version       : U32 := QUIC_Version_1)
   with
     Pre  => Token.Length >= 1,
     Post =>
       (if Status = Ok then Out_Packet.Length >= 24
        else Out_Packet = Empty_Datagram);

end Sparquic.Initial_Packet;
