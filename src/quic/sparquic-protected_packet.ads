pragma SPARK_Mode (On);

with Sparquic.Types;         use Sparquic.Types;
with Sparquic.Header;        use Sparquic.Header;
with Sparquic.Packet_Number; use Sparquic.Packet_Number;
with Sparquic.Crypto;        use Sparquic.Crypto;

--  Pluggable QUIC module: RFC 9000 + RFC 9001 Protected Handshake (Long Header)
--  and 1-RTT (Short Header) Packet Builders & Parsers.
package Sparquic.Protected_Packet is
   type Parsed_Handshake is record
      Header        : Long_Header_Info    := Empty_Long_Header;
      Packet_Number : Packet_Number_Value := 0;
      PN_Len        : PN_Length           := 1;
      Payload       : Datagram            := Empty_Datagram;
      Packet_Bytes  : Datagram_Length     := 0;
   end record;

   Empty_Parsed_Handshake : constant Parsed_Handshake :=
     (Header        => Empty_Long_Header,
      Packet_Number => 0,
      PN_Len        => 1,
      Payload       => Empty_Datagram,
      Packet_Bytes  => 0);

   type Parsed_Short is record
      Header        : Short_Header_Info   := Empty_Short_Header;
      Packet_Number : Packet_Number_Value := 0;
      PN_Len        : PN_Length           := 1;
      Payload       : Datagram            := Empty_Datagram;
   end record;

   Empty_Parsed_Short : constant Parsed_Short :=
     (Header        => Empty_Short_Header,
      Packet_Number => 0,
      PN_Len        => 1,
      Payload       => Empty_Datagram);

   procedure Build_Protected_Handshake
     (DCID         : Connection_ID;
      SCID         : Connection_ID;
      PN           : Packet_Number_Value;
      PN_Len       : PN_Length;
      Plain_Frames : Byte_Array;
      Keys         : QUIC_Keys;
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
       (if Plain_Frames'Length <= Max_Datagram_Size - 69 then Status = Ok)
       and then
       (if Status = Ok then
          Out_Packet.Length >= 27
          and then (Out_Packet.Data (1) and 16#C0#) = 16#C0#
          and then Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) = Handshake
          and then Decode_U32_BE
                     (Out_Packet.Data (2), Out_Packet.Data (3),
                      Out_Packet.Data (4), Out_Packet.Data (5)) = Version
        else
          Out_Packet = Empty_Datagram);

   procedure Parse_Protected_Handshake
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   with
     Global => null,
     Post   =>
       (if Status = Ok then
          Result.Header.Packet_Type = Handshake
          and then Is_Supported_QUIC_Version (Result.Header.Version)
          and then (Result.Header.Type_Specific and 16#0C#) = 0
          and then Natural (Result.Header.Type_Specific and 16#03#) + 1 = Result.PN_Len
          and then Result.Packet_Bytes >= 27
          and then Result.Packet_Bytes <= Wire.Length
          and then Result.Payload.Length <= Result.Packet_Bytes - 20
        else
          Result = Empty_Parsed_Handshake);

   --  Build a protected QUIC 0-RTT Early Data Long-Header packet (RFC 9000 §17.2.3 / RFC 9369).
   procedure Build_Protected_Zero_RTT
     (DCID         : Connection_ID;
      SCID         : Connection_ID;
      PN           : Packet_Number_Value;
      PN_Len       : PN_Length;
      Plain_Frames : Byte_Array;
      Keys         : QUIC_Keys;
      Out_Packet   : out Datagram;
      Status       : out Status_Code;
      Version      : U32 := QUIC_Version_1)
   with
     Global => null,
     Pre    => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size - 64,
     Post   =>
       (Status in Ok | Buffer_Too_Small)
       and then
       (if Plain_Frames'Length <= Max_Datagram_Size - 69 then Status = Ok)
       and then
       (if Status = Ok then
          Out_Packet.Length >= 23
          and then (Out_Packet.Data (1) and 16#C0#) = 16#C0#
          and then Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) = Zero_RTT
          and then Decode_U32_BE
                     (Out_Packet.Data (2), Out_Packet.Data (3),
                      Out_Packet.Data (4), Out_Packet.Data (5)) = Version
        else
          Out_Packet = Empty_Datagram);

   --  Parse, unprotect, decrypt, and authenticate a QUIC 0-RTT packet.
   procedure Parse_Protected_Zero_RTT
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   with
     Global => null,
     Post   =>
       (if Status = Ok then
          Result.Header.Packet_Type = Zero_RTT
          and then Is_Supported_QUIC_Version (Result.Header.Version)
          and then (Result.Header.Type_Specific and 16#0C#) = 0
          and then Natural (Result.Header.Type_Specific and 16#03#) + 1 = Result.PN_Len
          and then Result.Packet_Bytes >= 23
          and then Result.Packet_Bytes <= Wire.Length
          and then Result.Payload.Length <= Result.Packet_Bytes - 20
        else
          Result = Empty_Parsed_Handshake);

   procedure Build_Protected_Short_Into
     (DCID             : Connection_ID;
      Spin_Bit         : Boolean;
      Key_Phase        : Boolean;
      PN               : Packet_Number_Value;
      PN_Len           : PN_Length;
      Plain_Frames     : Byte_Array;
      Keys             : QUIC_Keys;
      Out_Packet       : in out Datagram;
      Status           : out Status_Code;
      Grease_Fixed_Bit : Boolean := False)
   with
     Global => null,
     Pre    => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post   =>
       (Status in Ok | Buffer_Too_Small)
       and then
       (if Plain_Frames'Length <= Max_Datagram_Size - 41 then Status = Ok)
       and then
       (if Status = Ok then
          Out_Packet.Length >= 21
          and then (Out_Packet.Data (1) and 16#80#) = 0
          and then (if not Grease_Fixed_Bit then (Out_Packet.Data (1) and 16#C0#) = 16#40#)
          and then (((Out_Packet.Data (1) and 16#20#) /= 0) = Spin_Bit)
          and then (for all I in 1 .. DCID.Length =>
                      Out_Packet.Data (1 + I) = DCID.Data (I))
        else
          Out_Packet.Length = 0);

   procedure Build_Protected_Short
     (DCID             : Connection_ID;
      Spin_Bit         : Boolean;
      Key_Phase        : Boolean;
      PN               : Packet_Number_Value;
      PN_Len           : PN_Length;
      Plain_Frames     : Byte_Array;
      Keys             : QUIC_Keys;
      Out_Packet       : out Datagram;
      Status           : out Status_Code;
      Grease_Fixed_Bit : Boolean := False)
   with
     Global => null,
     Pre    => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post   =>
       (Status in Ok | Buffer_Too_Small)
       and then
       (if Plain_Frames'Length <= Max_Datagram_Size - 41 then Status = Ok)
       and then
       (if Status = Ok then
          Out_Packet.Length >= 21
          and then (Out_Packet.Data (1) and 16#80#) = 0
          and then (if not Grease_Fixed_Bit then (Out_Packet.Data (1) and 16#C0#) = 16#40#)
          and then (((Out_Packet.Data (1) and 16#20#) /= 0) = Spin_Bit)
          and then (for all I in 1 .. DCID.Length =>
                      Out_Packet.Data (1 + I) = DCID.Data (I))
        else
          Out_Packet = Empty_Datagram);

   procedure Parse_Protected_Short_Into
     (Wire                    : Datagram;
      Expected_DCID_Len       : CID_Length;
      Keys                    : QUIC_Keys;
      Largest_PN              : Packet_Number_Value;
      Has_Largest             : Boolean;
      Result                  : in out Parsed_Short;
      Status                  : out Status_Code;
      Allow_Greased_Fixed_Bit : Boolean := False)
   with
     Global => null,
     Post   =>
       (if Status = Ok then
          Wire.Length >= 21 + Expected_DCID_Len
          and then Result.Header.DCID.Length = Expected_DCID_Len
          and then (Result.Header.Type_Specific and 16#18#) = 0
          and then Natural (Result.Header.Type_Specific and 16#03#) + 1 = Result.PN_Len
          and then Result.Payload.Length =
                     Wire.Length - 1 - Expected_DCID_Len - Result.PN_Len - 16
        else
          Result.Payload.Length = 0);

   procedure Parse_Protected_Short
     (Wire                    : Datagram;
      Expected_DCID_Len       : CID_Length;
      Keys                    : QUIC_Keys;
      Largest_PN              : Packet_Number_Value;
      Has_Largest             : Boolean;
      Result                  : out Parsed_Short;
      Status                  : out Status_Code;
      Allow_Greased_Fixed_Bit : Boolean := False)
   with
     Global => null,
     Post   =>
       (if Status = Ok then
          Wire.Length >= 21 + Expected_DCID_Len
          and then Result.Header.DCID.Length = Expected_DCID_Len
          and then (Result.Header.Type_Specific and 16#18#) = 0
          and then Natural (Result.Header.Type_Specific and 16#03#) + 1 = Result.PN_Len
          and then Result.Payload.Length =
                     Wire.Length - 1 - Expected_DCID_Len - Result.PN_Len - 16
        else
          Result = Empty_Parsed_Short);

end Sparquic.Protected_Packet;
