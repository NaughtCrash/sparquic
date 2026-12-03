pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;

--  Pluggable QUIC module: RFC 9000 Section 17 Long & Short Packet Headers.
package Sparquic.Header is
   QUIC_Version_1 : constant U32 := Protocol_Version_1;
   QUIC_Version_2 : constant U32 := Protocol_Version_2;

   Max_CID_Length : constant := Protocol_Max_CID_Length;

   subtype CID_Length is Natural  range 0 .. Max_CID_Length;
   subtype CID_Index  is Positive range 1 .. Max_CID_Length;
   subtype CID_Buffer is Byte_Array (CID_Index);

   type Connection_ID is record
      Length : CID_Length;
      Data   : CID_Buffer;
   end record;

   Empty_CID : constant Connection_ID :=
     (Length => 0,
      Data   => [others => 0]);

   function CIDs_Equal (A, B : Connection_ID) return Boolean is
     (A.Length = B.Length
      and then (for all I in 1 .. A.Length => A.Data (I) = B.Data (I)));

   type Long_Packet_Type is (Initial, Zero_RTT, Handshake, Retry);

   function Packet_Type_Bits (T : Long_Packet_Type) return Byte is
     (case T is
         when Initial   => 16#00#,
         when Zero_RTT  => 16#10#,
         when Handshake => 16#20#,
         when Retry     => 16#30#);

   function Bits_To_Packet_Type (B : Byte) return Long_Packet_Type is
     (case (B and 16#30#) / 16 is
         when 0      => Initial,
         when 1      => Zero_RTT,
         when 2      => Handshake,
         when others => Retry);

   --  RFC 9369: QUIC v2 flipped long-header packet type bits.
   function Is_Supported_QUIC_Version (V : U32) return Boolean is
     (V = QUIC_Version_1 or else V = QUIC_Version_2);

   function Packet_Type_Bits_Ver (T : Long_Packet_Type; Version : U32) return Byte is
     (if Version = QUIC_Version_2 then
        (case T is
            when Retry     => 16#00#,
            when Initial   => 16#10#,
            when Zero_RTT  => 16#20#,
            when Handshake => 16#30#)
      else Packet_Type_Bits (T))
   with
     Global => null,
     Post   => (Packet_Type_Bits_Ver'Result and 16#CF#) = 0;

   function Bits_To_Packet_Type_Ver (B : Byte; Version : U32) return Long_Packet_Type is
     (if Version = QUIC_Version_2 then
        (case (B and 16#30#) / 16 is
            when 0      => Retry,
            when 1      => Initial,
            when 2      => Zero_RTT,
            when others => Handshake)
      else Bits_To_Packet_Type (B))
   with
     Global => null;

   type Long_Header_Info is record
      Packet_Type   : Long_Packet_Type := Initial;
      Version       : U32              := QUIC_Version_1;
      DCID          : Connection_ID    := Empty_CID;
      SCID          : Connection_ID    := Empty_CID;
      Type_Specific : Byte             := 0; --  Low 4 bits of first byte
   end record;

   Empty_Long_Header : constant Long_Header_Info :=
     (Packet_Type   => Initial,
      Version       => 0,
      DCID          => Empty_CID,
      SCID          => Empty_CID,
      Type_Specific => 0);

   type Short_Header_Info is record
      Spin_Bit      : Boolean       := False;
      Key_Phase     : Boolean       := False;
      DCID          : Connection_ID := Empty_CID;
      Type_Specific : Byte          := 0; --  Low 2 bits (PN length) + reserved bits
   end record;

   Empty_Short_Header : constant Short_Header_Info :=
     (Spin_Bit      => False,
      Key_Phase     => False,
      DCID          => Empty_CID,
      Type_Specific => 0);

   function Long_Header_Size (Info : Long_Header_Info) return Positive is
     (7 + Info.DCID.Length + Info.SCID.Length);

   function Short_Header_Size (Info : Short_Header_Info) return Positive is
     (1 + Info.DCID.Length);

   function Decode_U32_BE (B1, B2, B3, B4 : Byte) return U32 is
     (U32 (B1) * 2**24 + U32 (B2) * 2**16 + U32 (B3) * 2**8 + U32 (B4));

   --  Platinum Contract_Cases + frame condition: encode QUIC Long Header.
   procedure Encode_Long_Header
     (Info    : Long_Header_Info;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < Long_Header_Size (Info) =>
          Status = Buffer_Too_Small
          and then Written = 0
          and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Long_Header_Size (Info)
          and then Offset + Written - 1 <= Buf'Last
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Bits_To_Packet_Type_Ver (Buf (Offset), Info.Version) = Info.Packet_Type
          and then (Buf (Offset) and 16#0F#) = (Info.Type_Specific and 16#0F#)
          and then Decode_U32_BE
                     (Buf (Offset + 1), Buf (Offset + 2),
                      Buf (Offset + 3), Buf (Offset + 4)) = Info.Version
          and then Natural (Buf (Offset + 5)) = Info.DCID.Length
          and then (for all I in 1 .. Info.DCID.Length =>
                      Buf (Offset + 5 + I) = Info.DCID.Data (I))
          and then Natural (Buf (Offset + 6 + Info.DCID.Length)) = Info.SCID.Length
          and then (for all I in 1 .. Info.SCID.Length =>
                      Buf (Offset + 6 + Info.DCID.Length + I) = Info.SCID.Data (I))
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Platinum Contract_Cases: decode QUIC Long Header from Buf (Offset .. Limit).
   procedure Decode_Long_Header
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Long_Header_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit or else Limit - Offset + 1 < 7 =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#C0#) /= 16#C0# =>
          Status = Invalid_Header and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Natural (Buf (Offset + 5)) > Max_CID_Length =>
          Status = Invalid_Length and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 < 7 + Natural (Buf (Offset + 5)) =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 >= 7 + Natural (Buf (Offset + 5))
          and then Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) > Max_CID_Length =>
          Status = Invalid_Length and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 >= 7 + Natural (Buf (Offset + 5))
          and then Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) <= Max_CID_Length
          and then Limit - Offset + 1 <
                   7 + Natural (Buf (Offset + 5))
                     + Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        others =>
          Status = Ok
          and then Consumed = Long_Header_Size (Info)
          and then Offset + Consumed - 1 <= Limit
          and then Info.Packet_Type = Bits_To_Packet_Type_Ver (Buf (Offset), Info.Version)
          and then Info.Type_Specific = (Buf (Offset) and 16#0F#)
          and then Info.Version =
                   Decode_U32_BE
                     (Buf (Offset + 1), Buf (Offset + 2),
                      Buf (Offset + 3), Buf (Offset + 4))
          and then Info.DCID.Length = Natural (Buf (Offset + 5))
          and then (for all I in 1 .. Info.DCID.Length =>
                      Info.DCID.Data (I) = Buf (Offset + 5 + I))
          and then Info.SCID.Length = Natural (Buf (Offset + 6 + Info.DCID.Length))
          and then (for all I in 1 .. Info.SCID.Length =>
                      Info.SCID.Data (I) = Buf (Offset + 6 + Info.DCID.Length + I)));

   --  RFC 9287: decode QUIC Long Header allowing greased (0) Fixed Bit (0x40).
   procedure Decode_Long_Header_Greased
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Long_Header_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit or else Limit - Offset + 1 < 7 =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#80#) /= 16#80# =>
          Status = Invalid_Header and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#80#) = 16#80#
          and then Natural (Buf (Offset + 5)) > Max_CID_Length =>
          Status = Invalid_Length and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#80#) = 16#80#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 < 7 + Natural (Buf (Offset + 5)) =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#80#) = 16#80#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 >= 7 + Natural (Buf (Offset + 5))
          and then Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) > Max_CID_Length =>
          Status = Invalid_Length and then Consumed = 0 and then Info = Empty_Long_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 7
          and then (Buf (Offset) and 16#80#) = 16#80#
          and then Natural (Buf (Offset + 5)) <= Max_CID_Length
          and then Limit - Offset + 1 >= 7 + Natural (Buf (Offset + 5))
          and then Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) <= Max_CID_Length
          and then Limit - Offset + 1 <
                   7 + Natural (Buf (Offset + 5))
                     + Natural (Buf (Offset + 6 + Natural (Buf (Offset + 5)))) =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Long_Header,
        others =>
          Status = Ok
          and then Consumed = Long_Header_Size (Info)
          and then Offset + Consumed - 1 <= Limit
          and then Info.Packet_Type = Bits_To_Packet_Type_Ver (Buf (Offset), Info.Version)
          and then Info.Type_Specific = (Buf (Offset) and 16#0F#)
          and then Info.Version =
                   Decode_U32_BE
                     (Buf (Offset + 1), Buf (Offset + 2),
                      Buf (Offset + 3), Buf (Offset + 4))
          and then Info.DCID.Length = Natural (Buf (Offset + 5))
          and then (for all I in 1 .. Info.DCID.Length =>
                      Info.DCID.Data (I) = Buf (Offset + 5 + I))
          and then Info.SCID.Length = Natural (Buf (Offset + 6 + Info.DCID.Length))
          and then (for all I in 1 .. Info.SCID.Length =>
                      Info.SCID.Data (I) = Buf (Offset + 6 + Info.DCID.Length + I)));

   --  Platinum Contract_Cases + frame condition: encode QUIC Short Header (1-RTT).
   procedure Encode_Short_Header
     (Info    : Short_Header_Info;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
          or else Buf'Last - Offset + 1 < Short_Header_Size (Info) =>
          Status = Buffer_Too_Small
          and then Written = 0
          and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Written = Short_Header_Size (Info)
          and then Offset + Written - 1 <= Buf'Last
          and then (Buf (Offset) and 16#C0#) = 16#40#
          and then (((Buf (Offset) and 16#20#) /= 0) = Info.Spin_Bit)
          and then (((Buf (Offset) and 16#04#) /= 0) = Info.Key_Phase)
          and then (Buf (Offset) and 16#1B#) = (Info.Type_Specific and 16#1B#)
          and then (for all I in 1 .. Info.DCID.Length =>
                      Buf (Offset + I) = Info.DCID.Data (I))
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Written then
                         Buf (I) = Buf'Old (I))));

   --  Platinum Contract_Cases: decode QUIC Short Header (1-RTT).
   procedure Decode_Short_Header
     (Buf               : Byte_Array;
      Offset            : Positive;
      Limit             : Natural;
      Expected_DCID_Len : CID_Length;
      Info              : out Short_Header_Info;
      Consumed          : out Natural;
      Status            : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit or else Limit - Offset + 1 < 1 + Expected_DCID_Len =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Short_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 1 + Expected_DCID_Len
          and then (Buf (Offset) and 16#C0#) /= 16#40# =>
          Status = Invalid_Header and then Consumed = 0 and then Info = Empty_Short_Header,
        others =>
          Status = Ok
          and then Consumed = 1 + Expected_DCID_Len
          and then Offset + Consumed - 1 <= Limit
          and then Info.Spin_Bit = ((Buf (Offset) and 16#20#) /= 0)
          and then Info.Key_Phase = ((Buf (Offset) and 16#04#) /= 0)
          and then Info.Type_Specific = (Buf (Offset) and 16#1B#)
          and then Info.DCID.Length = Expected_DCID_Len
          and then (for all I in 1 .. Expected_DCID_Len =>
                      Info.DCID.Data (I) = Buf (Offset + I)));

   --  RFC 9287: decode Short Header allowing greased (zeroed) fixed bit 0x40.
   procedure Decode_Short_Header_Greased
     (Buf               : Byte_Array;
      Offset            : Positive;
      Limit             : Natural;
      Expected_DCID_Len : CID_Length;
      Info              : out Short_Header_Info;
      Consumed          : out Natural;
      Status            : out Status_Code)
   with
     Global         => null,
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit or else Limit - Offset + 1 < 1 + Expected_DCID_Len =>
          Status = Buffer_Too_Small and then Consumed = 0 and then Info = Empty_Short_Header,
        Offset <= Limit
          and then Limit - Offset + 1 >= 1 + Expected_DCID_Len
          and then (Buf (Offset) and 16#80#) /= 0 =>
          Status = Invalid_Header and then Consumed = 0 and then Info = Empty_Short_Header,
        others =>
          Status = Ok
          and then Consumed = 1 + Expected_DCID_Len
          and then Offset + Consumed - 1 <= Limit
          and then Info.Spin_Bit = ((Buf (Offset) and 16#20#) /= 0)
          and then Info.Key_Phase = ((Buf (Offset) and 16#04#) /= 0)
          and then Info.Type_Specific = (Buf (Offset) and 16#1B#)
          and then Info.DCID.Length = Expected_DCID_Len
          and then (for all I in 1 .. Expected_DCID_Len =>
                      Info.DCID.Data (I) = Buf (Offset + I)));

   --  Platinum Ghost Lemmas: round-trip proof for Long and Short Headers.
   procedure Lemma_Long_Header_Roundtrip (Info : Long_Header_Info) with
     Ghost, Global => null;

   procedure Lemma_Short_Header_Roundtrip (Info : Short_Header_Info) with
     Ghost, Global => null;

   --  RFC 9000 Section 10.3: 16-byte Stateless Reset Token & 23-byte random prefix
   subtype Stateless_Reset_Token  is Byte_Array (1 .. 16);
   subtype Stateless_Reset_Prefix is Byte_Array (1 .. 23);

   --  RFC 9000 Section 17.2.1 / RFC 9369: Build Version Negotiation advertising v2 + v1.
   procedure Build_Version_Negotiation
     (Client_DCID : Connection_ID;
      Client_SCID : Connection_ID;
      Out_Packet  : out Datagram)
   with
     Global => null,
     Post   => Out_Packet.Length = 15 + Client_SCID.Length + Client_DCID.Length
       and then (Out_Packet.Data (1) and 16#80#) = 16#80#
       and then Decode_U32_BE
                  (Out_Packet.Data (2), Out_Packet.Data (3),
                   Out_Packet.Data (4), Out_Packet.Data (5)) = 0
       and then Natural (Out_Packet.Data (6)) = Client_SCID.Length
       and then (for all I in 1 .. Client_SCID.Length =>
                   Out_Packet.Data (6 + I) = Client_SCID.Data (I))
       and then Natural (Out_Packet.Data (7 + Client_SCID.Length)) = Client_DCID.Length
       and then (for all I in 1 .. Client_DCID.Length =>
                   Out_Packet.Data (7 + Client_SCID.Length + I) = Client_DCID.Data (I))
       and then Decode_U32_BE
                  (Out_Packet.Data (8 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (9 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (10 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (11 + Client_SCID.Length + Client_DCID.Length)) = QUIC_Version_2
       and then Decode_U32_BE
                  (Out_Packet.Data (12 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (13 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (14 + Client_SCID.Length + Client_DCID.Length),
                   Out_Packet.Data (15 + Client_SCID.Length + Client_DCID.Length)) = QUIC_Version_1;

   --  RFC 9000 Section 10.3: Build a 39-byte Stateless Reset packet.
   procedure Build_Stateless_Reset
     (Prefix     : Stateless_Reset_Prefix;
      Token      : Stateless_Reset_Token;
      Out_Packet : out Datagram)
   with
     Global => null,
     Post   => Out_Packet.Length = 39
       and then Out_Packet.Length >= Protocol_Min_Stateless_Reset_Size
       and then (Out_Packet.Data (1) and 16#C0#) = 16#40#
       and then Out_Packet.Data (1) = ((Prefix (1) and 16#3F#) or 16#40#)
       and then (for all I in 2 .. 23 => Out_Packet.Data (I) = Prefix (I))
       and then (for all I in 1 .. 16 => Out_Packet.Data (23 + I) = Token (I));

   --  Compute exact wire byte length of a Long Header packet (Initial/Handshake/0-RTT)
   --  at Buf (Offset .. Limit) so coalesced packets can be skipped after keys are discarded.
   procedure Skip_Long_Packet
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Post   =>
       (Status in Ok | Invalid_Header | Invalid_Length | Buffer_Too_Small)
       and then
       (if Status = Ok then
          Offset <= Limit
          and then Consumed >= 8
          and then Consumed <= Limit - Offset + 1
          and then (Buf (Offset) and 16#C0#) = 16#C0#
          and then Decode_U32_BE
                     (Buf (Offset + 1), Buf (Offset + 2),
                      Buf (Offset + 3), Buf (Offset + 4)) /= 0
        else
          Consumed = 0);

end Sparquic.Header;
