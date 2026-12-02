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
     Pre  => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then Out_Packet.Length >= 27
        else Out_Packet = Empty_Datagram);

   procedure Parse_Protected_Handshake
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   with
     Post =>
       (if Status = Ok then
          Result.Header.Packet_Type = Handshake
          and then Result.Packet_Bytes >= 27
          and then Result.Packet_Bytes <= Wire.Length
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
     Pre  => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size - 64,
     Post =>
       (if Status = Ok then Out_Packet.Length >= 23
        else Out_Packet = Empty_Datagram);

   --  Parse, unprotect, decrypt, and authenticate a QUIC 0-RTT packet.
   procedure Parse_Protected_Zero_RTT
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   with
     Post =>
       (if Status = Ok then
          Result.Header.Packet_Type = Zero_RTT
          and then Result.Packet_Bytes >= 23
          and then Result.Packet_Bytes <= Wire.Length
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
     Pre  => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then Out_Packet.Length >= 21
        else Out_Packet.Length = 0);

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
     Pre  => Plain_Frames'Length >= 1
       and then Plain_Frames'Length <= Max_Datagram_Size,
     Post =>
       (if Status = Ok then Out_Packet.Length >= 21
        else Out_Packet = Empty_Datagram);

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
     Post =>
       (if Status /= Ok then Result.Payload.Length = 0);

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
     Post =>
       (if Status /= Ok then Result = Empty_Parsed_Short);

end Sparquic.Protected_Packet;
