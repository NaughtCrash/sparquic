pragma SPARK_Mode (On);

with Sparquic.VarInt;

package body Sparquic.Header is

   procedure Encode_Long_Header
     (Info    : Long_Header_Info;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Total   : constant Positive := Long_Header_Size (Info);
      SCID_At : Positive;
      Buf_Old : constant Byte_Array := Buf with Ghost;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      SCID_At := Offset + 6 + Info.DCID.Length;

      Buf (Offset)     := 16#C0# or Packet_Type_Bits_Ver (Info.Packet_Type, Info.Version)
                          or (Info.Type_Specific and 16#0F#);
      Buf (Offset + 1) := Byte (Info.Version / 2**24);
      Buf (Offset + 2) := Byte ((Info.Version / 2**16) mod 2**8);
      Buf (Offset + 3) := Byte ((Info.Version / 2**8) mod 2**8);
      Buf (Offset + 4) := Byte (Info.Version mod 2**8);
      Buf (Offset + 5) := Byte (Info.DCID.Length);

      for I in 1 .. Info.DCID.Length loop
         Buf (Offset + 5 + I) := Info.DCID.Data (I);
         pragma Loop_Invariant
           ((Buf (Offset) and 16#C0#) = 16#C0#
            and then Bits_To_Packet_Type_Ver (Buf (Offset), Info.Version) = Info.Packet_Type
            and then (Buf (Offset) and 16#0F#) = (Info.Type_Specific and 16#0F#)
            and then Decode_U32_BE
                       (Buf (Offset + 1), Buf (Offset + 2),
                        Buf (Offset + 3), Buf (Offset + 4)) = Info.Version
            and then Natural (Buf (Offset + 5)) = Info.DCID.Length
            and then (for all J in 1 .. I =>
                        Buf (Offset + 5 + J) = Info.DCID.Data (J))
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Total then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Buf (SCID_At) := Byte (Info.SCID.Length);

      for I in 1 .. Info.SCID.Length loop
         Buf (SCID_At + I) := Info.SCID.Data (I);
         pragma Loop_Invariant
           ((Buf (Offset) and 16#C0#) = 16#C0#
            and then Bits_To_Packet_Type_Ver (Buf (Offset), Info.Version) = Info.Packet_Type
            and then (Buf (Offset) and 16#0F#) = (Info.Type_Specific and 16#0F#)
            and then Decode_U32_BE
                       (Buf (Offset + 1), Buf (Offset + 2),
                        Buf (Offset + 3), Buf (Offset + 4)) = Info.Version
            and then Natural (Buf (Offset + 5)) = Info.DCID.Length
            and then (for all J in 1 .. Info.DCID.Length =>
                        Buf (Offset + 5 + J) = Info.DCID.Data (J))
            and then Natural (Buf (SCID_At)) = Info.SCID.Length
            and then (for all J in 1 .. I =>
                        Buf (SCID_At + J) = Info.SCID.Data (J))
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Total then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Written := Total;
      Status  := Ok;
   end Encode_Long_Header;

   procedure Decode_Long_Header
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Long_Header_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      First    : Byte;
      DCID_Len : Natural;
      SCID_Len : Natural;
      SCID_At  : Positive;
   begin
      Info     := Empty_Long_Header;
      Consumed := 0;

      if Offset > Limit or else Limit - Offset + 1 < 7 then
         Status := Buffer_Too_Small;
         return;
      end if;

      First := Buf (Offset);
      if (First and 16#C0#) /= 16#C0# then
         Status := Invalid_Header;
         return;
      end if;

      DCID_Len := Natural (Buf (Offset + 5));
      if DCID_Len > Max_CID_Length then
         Status := Invalid_Length;
         return;
      end if;

      if Limit - Offset + 1 < 7 + DCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      SCID_At  := Offset + 6 + DCID_Len;
      SCID_Len := Natural (Buf (SCID_At));
      if SCID_Len > Max_CID_Length then
         Status := Invalid_Length;
         return;
      end if;

      if Limit - Offset + 1 < 7 + DCID_Len + SCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Info.Version       := Decode_U32_BE
        (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4));
      Info.Packet_Type   := Bits_To_Packet_Type_Ver (First, Info.Version);
      Info.Type_Specific := First and 16#0F#;
      Info.DCID.Length   := DCID_Len;

      for I in 1 .. DCID_Len loop
         Info.DCID.Data (I) := Buf (Offset + 5 + I);
         pragma Loop_Invariant
           (Info.Version = Decode_U32_BE
              (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4))
            and then Info.Packet_Type = Bits_To_Packet_Type_Ver (First, Info.Version)
            and then Info.Type_Specific = (First and 16#0F#)
            and then Info.DCID.Length = DCID_Len
            and then (for all J in 1 .. I =>
                        Info.DCID.Data (J) = Buf (Offset + 5 + J)));
      end loop;

      Info.SCID.Length := SCID_Len;
      for I in 1 .. SCID_Len loop
         Info.SCID.Data (I) := Buf (SCID_At + I);
         pragma Loop_Invariant
           (Info.Version = Decode_U32_BE
              (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4))
            and then Info.Packet_Type = Bits_To_Packet_Type_Ver (First, Info.Version)
            and then Info.Type_Specific = (First and 16#0F#)
            and then Info.DCID.Length = DCID_Len
            and then (for all J in 1 .. DCID_Len =>
                        Info.DCID.Data (J) = Buf (Offset + 5 + J))
            and then Info.SCID.Length = SCID_Len
            and then (for all J in 1 .. I =>
                        Info.SCID.Data (J) = Buf (SCID_At + J)));
      end loop;

      Consumed := 7 + DCID_Len + SCID_Len;
      Status   := Ok;
   end Decode_Long_Header;

   procedure Decode_Long_Header_Greased
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Info     : out Long_Header_Info;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      First    : Byte;
      DCID_Len : Natural;
      SCID_Len : Natural;
      SCID_At  : Positive;
   begin
      Info     := Empty_Long_Header;
      Consumed := 0;

      if Offset > Limit or else Limit - Offset + 1 < 7 then
         Status := Buffer_Too_Small;
         return;
      end if;

      First := Buf (Offset);
      if (First and 16#80#) /= 16#80# then
         Status := Invalid_Header;
         return;
      end if;

      DCID_Len := Natural (Buf (Offset + 5));
      if DCID_Len > Max_CID_Length then
         Status := Invalid_Length;
         return;
      end if;

      if Limit - Offset + 1 < 7 + DCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      SCID_At  := Offset + 6 + DCID_Len;
      SCID_Len := Natural (Buf (SCID_At));
      if SCID_Len > Max_CID_Length then
         Status := Invalid_Length;
         return;
      end if;

      if Limit - Offset + 1 < 7 + DCID_Len + SCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Info.Version       := Decode_U32_BE
        (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4));
      Info.Packet_Type   := Bits_To_Packet_Type_Ver (First, Info.Version);
      Info.Type_Specific := First and 16#0F#;
      Info.DCID.Length   := DCID_Len;

      for I in 1 .. DCID_Len loop
         Info.DCID.Data (I) := Buf (Offset + 5 + I);
         pragma Loop_Invariant
           (Info.Version = Decode_U32_BE
              (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4))
            and then Info.Packet_Type = Bits_To_Packet_Type_Ver (First, Info.Version)
            and then Info.Type_Specific = (First and 16#0F#)
            and then Info.DCID.Length = DCID_Len
            and then (for all J in 1 .. I =>
                        Info.DCID.Data (J) = Buf (Offset + 5 + J)));
      end loop;

      Info.SCID.Length := SCID_Len;
      for I in 1 .. SCID_Len loop
         Info.SCID.Data (I) := Buf (SCID_At + I);
         pragma Loop_Invariant
           (Info.Version = Decode_U32_BE
              (Buf (Offset + 1), Buf (Offset + 2), Buf (Offset + 3), Buf (Offset + 4))
            and then Info.Packet_Type = Bits_To_Packet_Type_Ver (First, Info.Version)
            and then Info.Type_Specific = (First and 16#0F#)
            and then Info.DCID.Length = DCID_Len
            and then (for all J in 1 .. DCID_Len =>
                        Info.DCID.Data (J) = Buf (Offset + 5 + J))
            and then Info.SCID.Length = SCID_Len
            and then (for all J in 1 .. I =>
                        Info.SCID.Data (J) = Buf (SCID_At + J)));
      end loop;

      Consumed := 7 + DCID_Len + SCID_Len;
      Status   := Ok;
   end Decode_Long_Header_Greased;

   procedure Encode_Short_Header
     (Info    : Short_Header_Info;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   is
      Total   : constant Positive := Short_Header_Size (Info);
      Flags   : Byte := 16#40# or (Info.Type_Specific and 16#1B#);
      Buf_Old : constant Byte_Array := Buf with Ghost;
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Total then
         Written := 0;
         Status  := Buffer_Too_Small;
         return;
      end if;

      if Info.Spin_Bit then
         Flags := Flags or 16#20#;
      end if;
      if Info.Key_Phase then
         Flags := Flags or 16#04#;
      end if;

      Buf (Offset) := Flags;

      for I in 1 .. Info.DCID.Length loop
         Buf (Offset + I) := Info.DCID.Data (I);
         pragma Loop_Invariant
           (Buf (Offset) = Flags
            and then (for all J in 1 .. I => Buf (Offset + J) = Info.DCID.Data (J))
            and then (for all J in Buf'Range =>
                        (if J < Offset or else J >= Offset + Total then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Written := Total;
      Status  := Ok;
   end Encode_Short_Header;

   procedure Decode_Short_Header
     (Buf               : Byte_Array;
      Offset            : Positive;
      Limit             : Natural;
      Expected_DCID_Len : CID_Length;
      Info              : out Short_Header_Info;
      Consumed          : out Natural;
      Status            : out Status_Code)
   is
      First : Byte;
   begin
      Info     := Empty_Short_Header;
      Consumed := 0;

      if Offset > Limit or else Limit - Offset + 1 < 1 + Expected_DCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      First := Buf (Offset);
      if (First and 16#C0#) /= 16#40# then
         Status := Invalid_Header;
         return;
      end if;

      Info.Spin_Bit      := (First and 16#20#) /= 0;
      Info.Key_Phase     := (First and 16#04#) /= 0;
      Info.Type_Specific := First and 16#1B#;
      Info.DCID.Length   := Expected_DCID_Len;

      for I in 1 .. Expected_DCID_Len loop
         Info.DCID.Data (I) := Buf (Offset + I);
         pragma Loop_Invariant
           (Info.Spin_Bit = ((First and 16#20#) /= 0)
            and then Info.Key_Phase = ((First and 16#04#) /= 0)
            and then Info.Type_Specific = (First and 16#1B#)
            and then Info.DCID.Length = Expected_DCID_Len
            and then (for all J in 1 .. I => Info.DCID.Data (J) = Buf (Offset + J)));
      end loop;

      Consumed := 1 + Expected_DCID_Len;
      Status   := Ok;
   end Decode_Short_Header;

   procedure Decode_Short_Header_Greased
     (Buf               : Byte_Array;
      Offset            : Positive;
      Limit             : Natural;
      Expected_DCID_Len : CID_Length;
      Info              : out Short_Header_Info;
      Consumed          : out Natural;
      Status            : out Status_Code)
   is
      First : Byte;
   begin
      Info     := Empty_Short_Header;
      Consumed := 0;

      if Offset > Limit or else Limit - Offset + 1 < 1 + Expected_DCID_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      First := Buf (Offset);
      if (First and 16#80#) /= 0 then
         Status := Invalid_Header;
         return;
      end if;

      Info.Spin_Bit      := (First and 16#20#) /= 0;
      Info.Key_Phase     := (First and 16#04#) /= 0;
      Info.Type_Specific := First and 16#1B#;
      Info.DCID.Length   := Expected_DCID_Len;

      for I in 1 .. Expected_DCID_Len loop
         Info.DCID.Data (I) := Buf (Offset + I);
         pragma Loop_Invariant
           (Info.Spin_Bit = ((First and 16#20#) /= 0)
            and then Info.Key_Phase = ((First and 16#04#) /= 0)
            and then Info.Type_Specific = (First and 16#1B#)
            and then Info.DCID.Length = Expected_DCID_Len
            and then (for all J in 1 .. I => Info.DCID.Data (J) = Buf (Offset + J)));
      end loop;

      Consumed := 1 + Expected_DCID_Len;
      Status   := Ok;
   end Decode_Short_Header_Greased;

   procedure Lemma_Long_Header_Roundtrip (Info : Long_Header_Info) is
      Buf      : Datagram_Buffer := [others => 0];
      Written  : Natural;
      Decoded  : Long_Header_Info;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Encode_Long_Header (Info, Buf, 1, Written, Status);
      pragma Assert (Status = Ok);

      Decode_Long_Header (Buf, 1, Written, Decoded, Consumed, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Consumed = Written);
      pragma Assert (Decoded.Packet_Type = Info.Packet_Type);
      pragma Assert (Decoded.Version = Info.Version);
      pragma Assert (Decoded.Type_Specific = (Info.Type_Specific and 16#0F#));
      pragma Assert (CIDs_Equal (Decoded.DCID, Info.DCID));
      pragma Assert (CIDs_Equal (Decoded.SCID, Info.SCID));
   end Lemma_Long_Header_Roundtrip;

   procedure Lemma_Short_Header_Roundtrip (Info : Short_Header_Info) is
      Buf      : Datagram_Buffer := [others => 0];
      Written  : Natural;
      Decoded  : Short_Header_Info;
      Consumed : Natural;
      Status   : Status_Code;
   begin
      Encode_Short_Header (Info, Buf, 1, Written, Status);
      pragma Assert (Status = Ok);

      Decode_Short_Header (Buf, 1, Written, Info.DCID.Length, Decoded, Consumed, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Consumed = Written);
      pragma Assert (Decoded.Spin_Bit = Info.Spin_Bit);
      pragma Assert (Decoded.Key_Phase = Info.Key_Phase);
      pragma Assert (Decoded.Type_Specific = (Info.Type_Specific and 16#1B#));
      pragma Assert (CIDs_Equal (Decoded.DCID, Info.DCID));
   end Lemma_Short_Header_Roundtrip;

   procedure Build_Version_Negotiation
     (Client_DCID : Connection_ID;
      Client_SCID : Connection_ID;
      Out_Packet  : out Datagram)
   is
      Pos : Positive := 1;
   begin
      Out_Packet := Empty_Datagram;
      --  First byte: Form=1 (0x80) | unused random bits (0xC0)
      Out_Packet.Data (Pos) := 16#C0#;
      --  Version = 0x00000000 (Version Negotiation)
      Out_Packet.Data (Pos + 1) := 0;
      Out_Packet.Data (Pos + 2) := 0;
      Out_Packet.Data (Pos + 3) := 0;
      Out_Packet.Data (Pos + 4) := 0;
      Pos := 6;

      --  DCID = Client's SCID
      Out_Packet.Data (Pos) := Byte (Client_SCID.Length);
      Pos := Pos + 1;
      for I in 1 .. Client_SCID.Length loop
         pragma Loop_Invariant
           (Pos = 7
            and then Out_Packet.Data (1) = 16#C0#
            and then Out_Packet.Data (2) = 0
            and then Out_Packet.Data (3) = 0
            and then Out_Packet.Data (4) = 0
            and then Out_Packet.Data (5) = 0
            and then Out_Packet.Data (6) = Byte (Client_SCID.Length)
            and then (for all J in 1 .. I - 1 =>
                        Out_Packet.Data (6 + J) = Client_SCID.Data (J)));
         Out_Packet.Data (Pos + I - 1) := Client_SCID.Data (I);
      end loop;
      Pos := Pos + Client_SCID.Length;

      --  SCID = Client's DCID
      Out_Packet.Data (Pos) := Byte (Client_DCID.Length);
      Pos := Pos + 1;
      for I in 1 .. Client_DCID.Length loop
         pragma Loop_Invariant
           (Pos = 8 + Client_SCID.Length
            and then Out_Packet.Data (1) = 16#C0#
            and then Out_Packet.Data (2) = 0
            and then Out_Packet.Data (3) = 0
            and then Out_Packet.Data (4) = 0
            and then Out_Packet.Data (5) = 0
            and then Out_Packet.Data (6) = Byte (Client_SCID.Length)
            and then (for all J in 1 .. Client_SCID.Length =>
                        Out_Packet.Data (6 + J) = Client_SCID.Data (J))
            and then Out_Packet.Data (7 + Client_SCID.Length) = Byte (Client_DCID.Length)
            and then (for all J in 1 .. I - 1 =>
                        Out_Packet.Data (7 + Client_SCID.Length + J) = Client_DCID.Data (J)));
         Out_Packet.Data (Pos + I - 1) := Client_DCID.Data (I);
      end loop;
      Pos := Pos + Client_DCID.Length;

      --  Supported Versions = QUIC v2 (0x6B3343CF) and QUIC v1 (0x00000001)
      Out_Packet.Data (Pos)     := 16#6B#;
      Out_Packet.Data (Pos + 1) := 16#33#;
      Out_Packet.Data (Pos + 2) := 16#43#;
      Out_Packet.Data (Pos + 3) := 16#CF#;
      Out_Packet.Data (Pos + 4) := 0;
      Out_Packet.Data (Pos + 5) := 0;
      Out_Packet.Data (Pos + 6) := 0;
      Out_Packet.Data (Pos + 7) := 1;
      Out_Packet.Length         := Pos + 7;
   end Build_Version_Negotiation;

   procedure Build_Stateless_Reset
     (Prefix     : Stateless_Reset_Prefix;
      Token      : Stateless_Reset_Token;
      Out_Packet : out Datagram)
   is
   begin
      Out_Packet := Empty_Datagram;
      --  First byte: Form=0, Fixed=1 -> (Prefix(1) and 0x3F) or 0x40
      Out_Packet.Data (1) := (Prefix (1) and 16#3F#) or 16#40#;
      for I in 2 .. 23 loop
         pragma Loop_Invariant
           (Out_Packet.Data (1) = ((Prefix (1) and 16#3F#) or 16#40#)
            and then (for all J in 2 .. I - 1 => Out_Packet.Data (J) = Prefix (J)));
         Out_Packet.Data (I) := Prefix (I);
      end loop;
      for I in 1 .. 16 loop
         pragma Loop_Invariant
           (Out_Packet.Data (1) = ((Prefix (1) and 16#3F#) or 16#40#)
            and then (for all J in 2 .. 23 => Out_Packet.Data (J) = Prefix (J))
            and then (for all J in 1 .. I - 1 => Out_Packet.Data (23 + J) = Token (J)));
         Out_Packet.Data (23 + I) := Token (I);
      end loop;
      Out_Packet.Length := 39;
   end Build_Stateless_Reset;

   procedure Skip_Long_Packet
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Consumed : out Natural;
      Status   : out Status_Code)
   is
      LH      : Long_Header_Info;
      Hdr_C   : Natural;
      Pos     : Positive;
      Tok_V   : VarInt.VarInt_Value;
      Pay_V   : VarInt.VarInt_Value;
      C       : Natural;
      St      : Status_Code;
   begin
      Consumed := 0;
      Decode_Long_Header (Buf, Offset, Limit, LH, Hdr_C, St);
      if St /= Ok or else LH.Packet_Type = Retry or else LH.Version = 0 then
         Status := Invalid_Header;
         return;
      end if;
      if Hdr_C > Limit - Offset then
         Status := Buffer_Too_Small;
         return;
      end if;
      Pos := Offset + Hdr_C;

      if LH.Packet_Type = Initial then
         VarInt.Decode (Buf, Pos, Limit, Tok_V, C, St);
         if St /= Ok or else Tok_V > U64 (Limit - Pos - C + 1) then
            Status := Invalid_Length;
            return;
         end if;
         if C + Natural (Tok_V) > Limit - Pos then
            Status := Buffer_Too_Small;
            return;
         end if;
         Pos := Pos + C + Natural (Tok_V);
      end if;

      VarInt.Decode (Buf, Pos, Limit, Pay_V, C, St);
      if St /= Ok or else Pay_V = 0 or else C > Limit - Pos + 1
        or else Pay_V > U64 (Limit - Pos + 1 - C)
      then
         Status := Invalid_Length;
         return;
      end if;

      if (Pos - Offset) + C > Limit - Offset + 1 - Natural (Pay_V) then
         Status := Invalid_Length;
         return;
      end if;
      Consumed := (Pos - Offset) + C + Natural (Pay_V);
      Status   := Ok;
   end Skip_Long_Packet;

end Sparquic.Header;
