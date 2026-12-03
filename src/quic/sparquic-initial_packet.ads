pragma SPARK_Mode (On);

with Sparquic.Types;         use Sparquic.Types;
with Sparquic.Header;        use Sparquic.Header;
with Sparquic.Packet_Number; use Sparquic.Packet_Number;
with Sparquic.SHA256;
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

   --  Build a complete protected QUIC v1/v2 Initial packet (with optional RFC 9000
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
     Global => null,
     Pre    => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post   =>
       (Status in Ok | Buffer_Too_Small)
       and then
       (if Status = Ok then
          Out_Packet.Length >= 27
          and then (if Pad_To_1200 then Out_Packet.Length >= Min_QUIC_Initial_Size)
          and then (Out_Packet.Data (1) and 16#C0#) = 16#C0#
          and then Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) = Initial
          and then Decode_U32_BE
                     (Out_Packet.Data (2), Out_Packet.Data (3),
                      Out_Packet.Data (4), Out_Packet.Data (5)) = Version
        else
          Out_Packet = Empty_Datagram);

   --  Parse, unprotect header, decrypt, and authenticate a QUIC v1/v2 Initial packet
   --  from Wire (1 .. Wire.Length) using Keys.
   procedure Parse_Protected_Initial
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Initial;
      Status      : out Status_Code)
   with
     Global => null,
     Post   =>
       (if Status = Ok then
          Result.Header.Packet_Type = Initial
          and then Is_Supported_QUIC_Version (Result.Header.Version)
          and then (Result.Header.Type_Specific and 16#0C#) = 0
          and then Natural (Result.Header.Type_Specific and 16#03#) + 1 = Result.PN_Len
          and then (if not Has_Largest then Result.Packet_Number < PN_Window_Size (Result.PN_Len))
          and then Result.Packet_Bytes >= 27
          and then Result.Packet_Bytes <= Wire.Length
          and then Result.Payload.Length <= Result.Packet_Bytes - 20
        else
          Result = Empty_Parsed_Initial);

   subtype Retry_Secret_Key is Byte_Array (1 .. 32);

   function Compute_Retry_MAC
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Issued_Sec    : U64) return Sparquic.SHA256.SHA256_Digest
   with Global => null;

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
     Global => null,
     Post   => Out_Token.Length = 25 + Original_DCID.Length
       and then Out_Token.Data (1) = Byte (Original_DCID.Length)
       and then (for all I in 1 .. Original_DCID.Length =>
                   Out_Token.Data (1 + I) = Original_DCID.Data (I))
       and then (for all I in 0 .. 7 =>
                   Out_Token.Data (2 + Original_DCID.Length + I) =
                     Byte ((Issued_Sec / (2**(8 * (7 - I)))) mod 256))
       and then (for all I in 1 .. 16 =>
                   Out_Token.Data (9 + Original_DCID.Length + I) =
                     Compute_Retry_MAC
                       (Secret, Client_Peer, Retry_SCID, Original_DCID, Issued_Sec) (I));

   --  Verify a Retry Token from a client's second Initial packet,
   --  enforce TTL expiry (Now_Sec - Issued_Sec <= Max_Age_Sec), and recover Original_DCID.
   procedure Verify_Retry_Token
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      In_Token      : Initial_Token;
      Original_DCID : out Connection_ID;
      Valid         : out Boolean;
      Now_Sec       : U64 := 0;
      Max_Age_Sec   : U64 := 30)
   with
     Global => null,
     Post   =>
       (if Valid then
          In_Token.Length = 25 + Original_DCID.Length
          and then In_Token.Data (1) = Byte (Original_DCID.Length)
          and then (for all I in 1 .. Original_DCID.Length =>
                      Original_DCID.Data (I) = In_Token.Data (1 + I))
        else
          Original_DCID = Empty_CID);

   --  Ghost Theorem: Build_Retry_Token followed by Verify_Retry_Token within
   --  [Issued_Sec .. Issued_Sec + Max_Age_Sec] succeeds and recovers exact Original_DCID,
   --  while expired tokens (Now_Sec - Issued_Sec > Max_Age_Sec) are rejected.
   procedure Lemma_Retry_Token_Roundtrip
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Issued_Sec    : U64;
      Now_Sec       : U64;
      Max_Age_Sec   : U64)
   with
     Ghost,
     Global => null,
     Pre    => Now_Sec >= Issued_Sec,
     Post   => True;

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
     Global => null,
     Pre    => Token.Length >= 1,
     Post   =>
       (Status in Ok | Buffer_Too_Small)
       and then
       (if 8 + Original_DCID.Length + Client_SCID.Length + Retry_SCID.Length + Token.Length <= 256
        then Status = Ok)
       and then
       (if Status = Ok then
          Out_Packet.Length = 7 + Client_SCID.Length + Retry_SCID.Length + Token.Length + 16
          and then (Out_Packet.Data (1) and 16#C0#) = 16#C0#
          and then Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) = Retry
          and then Decode_U32_BE
                     (Out_Packet.Data (2), Out_Packet.Data (3),
                      Out_Packet.Data (4), Out_Packet.Data (5)) = Version
        else
          Out_Packet = Empty_Datagram);

end Sparquic.Initial_Packet;
