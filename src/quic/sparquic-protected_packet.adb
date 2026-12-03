pragma SPARK_Mode (On);

with Sparquic.VarInt;  use Sparquic.VarInt;
with Sparquic.AES_GCM; use Sparquic.AES_GCM;

package body Sparquic.Protected_Packet is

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
   is
      LH            : constant Long_Header_Info :=
        (Packet_Type   => Handshake,
         Version       => Version,
         DCID          => DCID,
         SCID          => SCID,
         Type_Specific => Byte (PN_Len - 1));
      LH_Len        : constant Positive := Long_Header_Size (LH);
      Min_Plain_Len : Natural := Plain_Frames'Length;
      Payload_Field : Natural;
      Len_Var_Len   : VarInt_Length;
      Total_Len     : Natural;
      Pos           : Positive;
      W             : Natural;
      St            : Status_Code;
      PN_Offset     : Buffer_Index;
      Nonce         : GCM_Nonce;
      Tag           : GCM_Tag;
   begin
      Out_Packet := Empty_Datagram;

      if PN_Len + Min_Plain_Len + Tag_Size < 20 then
         Min_Plain_Len := 20 - PN_Len - Tag_Size;
      end if;

      if Min_Plain_Len > Max_Datagram_Size - Tag_Size - PN_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Payload_Field := PN_Len + Min_Plain_Len + Tag_Size;
      Len_Var_Len   := Encoded_Length (VarInt_Value (Payload_Field));
      Total_Len     := LH_Len + Len_Var_Len + Payload_Field;

      if Total_Len > Max_Datagram_Size or else Total_Len < 27 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Encode_Long_Header (LH, Out_Packet.Data, 1, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := 1 + W;

      Encode (VarInt_Value (Payload_Field), Out_Packet.Data, Pos, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      PN_Offset := Pos + W;

      Encode_PN (PN, PN_Len, Out_Packet.Data, PN_Offset, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;

      declare
         Final_Len : constant Natural  := Min_Plain_Len;
         AAD_End   : constant Positive := PN_Offset + PN_Len - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         CT_End    : constant Positive := CT_Start + Final_Len - 1;
         AAD_Buf   : constant Byte_Array (1 .. AAD_End) := Out_Packet.Data (1 .. AAD_End);
      begin
         Nonce := Compute_Nonce (Keys.IV, PN);
         if Plain_Frames'Length = Final_Len then
            Seal_With_Keys
              (Keys       => Keys,
               Nonce      => Nonce,
               AAD        => AAD_Buf,
               Plaintext  => Plain_Frames,
               Ciphertext => Out_Packet.Data (CT_Start .. CT_End),
               Tag        => Tag);
         else
            declare
               Plain_Buf : Byte_Array (1 .. Final_Len) := [others => 0];
            begin
               for I in 0 .. Plain_Frames'Length - 1 loop
                  pragma Loop_Invariant (True);
                  Plain_Buf (1 + I) := Plain_Frames (Plain_Frames'First + I);
               end loop;
               Seal_With_Keys
                 (Keys       => Keys,
                  Nonce      => Nonce,
                  AAD        => AAD_Buf,
                  Plaintext  => Plain_Buf,
                  Ciphertext => Out_Packet.Data (CT_Start .. CT_End),
                  Tag        => Tag);
            end;
         end if;
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
            Out_Packet.Data (CT_End + I) := Tag (I);
         end loop;
      end;

      Out_Packet.Length := Total_Len;
      declare
         Hdr_1 : constant Byte := Out_Packet.Data (1) with Ghost;
      begin
         Apply_Header_Protection_Keys
           (Keys           => Keys,
            Is_Long_Header => True,
            PN_Offset      => PN_Offset,
            PN_Len         => PN_Len,
            Buf            => Out_Packet.Data,
            Packet_Len     => Total_Len,
            Status         => St);
         if St = Ok then
            pragma Assert ((Out_Packet.Data (1) and 16#C0#) = (Hdr_1 and 16#C0#));
            pragma Assert ((Out_Packet.Data (1) and 16#30#) = (Hdr_1 and 16#30#));
            pragma Assert
              (Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) =
                 Bits_To_Packet_Type_Ver (Hdr_1, Version));
         end if;
      end;

      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;

      Status := Ok;
   end Build_Protected_Handshake;

   procedure Parse_Protected_Handshake
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   is
      Work         : Datagram_Buffer := Wire.Data;
      LH           : Long_Header_Info;
      Pos          : Positive;
      C            : Natural;
      St           : Status_Code;
      Pay_Len_V    : VarInt_Value;
      Pay_Len      : Natural;
      PN_Offset    : Buffer_Index;
      Packet_End   : Natural;
      Unmasked_PNL : PN_Length;
      Trunc_PN     : U32;
      Full_PN      : Packet_Number_Value;
      Nonce        : GCM_Nonce;
      Tag          : GCM_Tag;
      Plain_Len    : Natural;
   begin
      Result := Empty_Parsed_Handshake;

      if Wire.Length < 27 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Decode_Long_Header_Greased (Work, 1, Wire.Length, LH, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      if LH.Packet_Type /= Handshake or else not Is_Supported_QUIC_Version (LH.Version) then
         Status := Invalid_Header;
         return;
      end if;
      Pos := 1 + C;

      Decode (Work, Pos, Wire.Length, Pay_Len_V, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Pos := Pos + C;

      if Pay_Len_V < 20 or else Pos > Wire.Length
        or else Pay_Len_V > U64 (Wire.Length - Pos + 1)
      then
         Status := Invalid_Length;
         return;
      end if;

      Pay_Len    := Natural (Pay_Len_V);
      pragma Assert (Pay_Len <= Wire.Length - Pos + 1);
      PN_Offset  := Pos;
      Packet_End := PN_Offset + Pay_Len - 1;

      if Packet_End < 27 then
         Status := Invalid_Length;
         return;
      end if;

      Remove_Header_Protection_Keys
        (Keys           => Keys,
         Is_Long_Header => True,
         PN_Offset      => PN_Offset,
         Buf            => Work,
         Packet_Len     => Packet_End,
         PN_Len         => Unmasked_PNL,
         Status         => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      if (Work (1) and 16#0C#) /= 0 then
         Status := Invalid_Header;
         return;
      end if;
      LH.Type_Specific := Work (1) and 16#0F#;

      Decode_PN_Truncated (Work, PN_Offset, Packet_End, Unmasked_PNL, Trunc_PN, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Full_PN := Reconstruct_PN (Largest_PN, Has_Largest, Trunc_PN, Unmasked_PNL);

      if Pay_Len < Unmasked_PNL + Tag_Size then
         Status := Invalid_Length;
         return;
      end if;
      Plain_Len := Pay_Len - Unmasked_PNL - Tag_Size;

      declare
         Dec_Len   : constant Natural  := Plain_Len;
         AAD_End   : constant Positive := PN_Offset + Unmasked_PNL - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         Tag_Start : constant Positive := CT_Start + Dec_Len;
         Plain_Buf : Byte_Array (1 .. Dec_Len);
      begin
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant (True);
            Tag (I) := Work (Tag_Start + I - 1);
         end loop;

         Nonce := Compute_Nonce (Keys.IV, Full_PN);
         Open_With_Keys
           (Keys       => Keys,
            Nonce      => Nonce,
            AAD        => Work (1 .. AAD_End),
            Ciphertext => Work (CT_Start .. CT_Start + Dec_Len - 1),
            Tag        => Tag,
            Plaintext  => Plain_Buf,
            Status     => St);

         if St /= Ok then
            Status := St;
            return;
         end if;

         Result.Payload.Length := Dec_Len;
         for I in 1 .. Dec_Len loop
            pragma Loop_Invariant (Packet_End <= Wire.Length);
            Result.Payload.Data (I) := Plain_Buf (I);
         end loop;
      end;

      Result.Header        := LH;
      Result.Packet_Number := Full_PN;
      Result.PN_Len        := Unmasked_PNL;
      Result.Packet_Bytes  := Packet_End;
      Status               := Ok;
   end Parse_Protected_Handshake;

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
   is
      LH            : constant Long_Header_Info :=
        (Packet_Type   => Zero_RTT,
         Version       => Version,
         DCID          => DCID,
         SCID          => SCID,
         Type_Specific => Byte (PN_Len - 1));
      LH_Len        : constant Positive := Long_Header_Size (LH);
      Min_Plain_Len : Natural := Plain_Frames'Length;
      Payload_Field : Natural;
      Len_Var_Len   : VarInt_Length;
      Total_Len     : Natural;
      Pos           : Positive;
      W             : Natural;
      St            : Status_Code;
      PN_Offset     : Positive;
      Nonce         : GCM_Nonce;
      Tag           : GCM_Tag;
   begin
      Out_Packet := Empty_Datagram;

      if PN_Len + Min_Plain_Len + Tag_Size < 20 then
         Min_Plain_Len := 20 - PN_Len - Tag_Size;
      end if;

      if Min_Plain_Len > Max_Datagram_Size - Tag_Size - PN_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Payload_Field := PN_Len + Min_Plain_Len + Tag_Size;
      Len_Var_Len   := Encoded_Length (VarInt_Value (Payload_Field));
      Total_Len     := LH_Len + Len_Var_Len + Payload_Field;

      if Total_Len > Max_Datagram_Size then
         Status := Buffer_Too_Small;
         return;
      end if;

      Encode_Long_Header (LH, Out_Packet.Data, 1, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := 1 + W;

      Encode (VarInt_Value (Payload_Field), Out_Packet.Data, Pos, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := Pos + W;

      PN_Offset := Pos;
      Encode_PN (PN, PN_Len, Out_Packet.Data, PN_Offset, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;

      declare
         AAD_End   : constant Positive := PN_Offset + PN_Len - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         CT_End    : constant Positive := CT_Start + Min_Plain_Len - 1;
         Plain_Buf : Datagram_Buffer := [others => 0];
         CT_Buf    : Datagram_Buffer := [others => 0];
      begin
         for I in 0 .. Plain_Frames'Length - 1 loop
            Plain_Buf (1 + I) := Plain_Frames (Plain_Frames'First + I);
         end loop;

         Nonce := Compute_Nonce (Keys.IV, PN);
         Seal_With_Keys
           (Keys       => Keys,
            Nonce      => Nonce,
            AAD        => Out_Packet.Data (1 .. AAD_End),
            Plaintext  => Plain_Buf (1 .. Min_Plain_Len),
            Ciphertext => CT_Buf (1 .. Min_Plain_Len),
            Tag        => Tag);

         for I in 1 .. Min_Plain_Len loop
            pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
            Out_Packet.Data (CT_Start + I - 1) := CT_Buf (I);
         end loop;
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
            Out_Packet.Data (CT_End + I) := Tag (I);
         end loop;
      end;

      Out_Packet.Length := Total_Len;
      declare
         Hdr_1 : constant Byte := Out_Packet.Data (1) with Ghost;
      begin
         Apply_Header_Protection_Keys
           (Keys           => Keys,
            Is_Long_Header => True,
            PN_Offset      => PN_Offset,
            PN_Len         => PN_Len,
            Buf            => Out_Packet.Data,
            Packet_Len     => Total_Len,
            Status         => St);
         if St = Ok then
            pragma Assert ((Out_Packet.Data (1) and 16#C0#) = (Hdr_1 and 16#C0#));
            pragma Assert ((Out_Packet.Data (1) and 16#30#) = (Hdr_1 and 16#30#));
            pragma Assert
              (Bits_To_Packet_Type_Ver (Out_Packet.Data (1), Version) =
                 Bits_To_Packet_Type_Ver (Hdr_1, Version));
         end if;
      end;

      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;

      Status := Ok;
   end Build_Protected_Zero_RTT;

   procedure Parse_Protected_Zero_RTT
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Handshake;
      Status      : out Status_Code)
   is
      Work         : Datagram_Buffer := Wire.Data;
      LH           : Long_Header_Info;
      Pos          : Positive;
      C            : Natural;
      St           : Status_Code;
      Pay_Len_V    : VarInt_Value;
      Pay_Len      : Natural;
      PN_Offset    : Positive;
      Packet_End   : Natural;
      Unmasked_PNL : PN_Length;
      Trunc_PN     : U32;
      Full_PN      : Packet_Number_Value;
      Nonce        : GCM_Nonce;
      Tag          : GCM_Tag;
      Plain_Len    : Natural;
   begin
      Result := Empty_Parsed_Handshake;

      if Wire.Length < 23 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Decode_Long_Header_Greased (Work, 1, Wire.Length, LH, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      if LH.Packet_Type /= Zero_RTT or else not Is_Supported_QUIC_Version (LH.Version) then
         Status := Invalid_Header;
         return;
      end if;
      Pos := 1 + C;

      Decode (Work, Pos, Wire.Length, Pay_Len_V, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Pos := Pos + C;

      if Pay_Len_V < 20 or else Pos > Wire.Length
        or else Pay_Len_V > U64 (Wire.Length - Pos + 1)
      then
         Status := Invalid_Length;
         return;
      end if;

      Pay_Len    := Natural (Pay_Len_V);
      PN_Offset  := Pos;
      Packet_End := PN_Offset + Pay_Len - 1;
      if Packet_End < 23 or else Packet_End > Wire.Length then
         Status := Invalid_Length;
         return;
      end if;

      Remove_Header_Protection_Keys
        (Keys           => Keys,
         Is_Long_Header => True,
         PN_Offset      => PN_Offset,
         Buf            => Work,
         Packet_Len     => Packet_End,
         PN_Len         => Unmasked_PNL,
         Status         => St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      if (Work (1) and 16#0C#) /= 0 then
         Status := Invalid_Header;
         return;
      end if;
      LH.Type_Specific := Work (1) and 16#0F#;

      Decode_PN_Truncated (Work, PN_Offset, Packet_End, Unmasked_PNL, Trunc_PN, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Full_PN := Reconstruct_PN (Largest_PN, Has_Largest, Trunc_PN, Unmasked_PNL);

      if Pay_Len < Unmasked_PNL + Tag_Size then
         Status := Invalid_Length;
         return;
      end if;
      Plain_Len := Pay_Len - Unmasked_PNL - Tag_Size;

      declare
         Dec_Len   : constant Natural  := Plain_Len;
         AAD_End   : constant Positive := PN_Offset + Unmasked_PNL - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         Tag_Start : constant Positive := CT_Start + Dec_Len;
         Plain_Buf : Byte_Array (1 .. Dec_Len);
      begin
         for I in 1 .. Tag_Size loop
            Tag (I) := Work (Tag_Start + I - 1);
         end loop;

         Nonce := Compute_Nonce (Keys.IV, Full_PN);
         Open_With_Keys
           (Keys       => Keys,
            Nonce      => Nonce,
            AAD        => Work (1 .. AAD_End),
            Ciphertext => Work (CT_Start .. CT_Start + Dec_Len - 1),
            Tag        => Tag,
            Plaintext  => Plain_Buf,
            Status     => St);

         if St /= Ok then
            Status := St;
            return;
         end if;

         Result.Payload.Length := Dec_Len;
         for I in 1 .. Dec_Len loop
            pragma Loop_Invariant (Packet_End <= Wire.Length);
            Result.Payload.Data (I) := Plain_Buf (I);
         end loop;
      end;

      Result.Header        := LH;
      Result.Packet_Number := Full_PN;
      Result.PN_Len        := Unmasked_PNL;
      Result.Packet_Bytes  := Packet_End;
      Status               := Ok;
   end Parse_Protected_Zero_RTT;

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
   is
      SH            : constant Short_Header_Info :=
        (Spin_Bit      => Spin_Bit,
         Key_Phase     => Key_Phase,
         DCID          => DCID,
         Type_Specific => Byte (PN_Len - 1));
      SH_Len        : constant Positive := Short_Header_Size (SH);
      Min_Plain_Len : Natural := Plain_Frames'Length;
      Total_Len     : Natural;
      W             : Natural;
      St            : Status_Code;
      PN_Offset     : Buffer_Index;
      Nonce         : GCM_Nonce;
      Tag           : GCM_Tag;
   begin
      Out_Packet.Length := 0;

      if PN_Len + Min_Plain_Len + Tag_Size < 20 then
         Min_Plain_Len := 20 - PN_Len - Tag_Size;
      end if;

      if Min_Plain_Len > Max_Datagram_Size - Tag_Size - PN_Len - SH_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Total_Len := SH_Len + PN_Len + Min_Plain_Len + Tag_Size;
      if Total_Len > Max_Datagram_Size or else Total_Len < 21 then
         Status := Buffer_Too_Small;
         return;
      end if;

      Encode_Short_Header (SH, Out_Packet.Data, 1, W, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      if Grease_Fixed_Bit then
         Out_Packet.Data (1) := Out_Packet.Data (1) and 16#BF#;
      end if;
      PN_Offset := 1 + W;

      Encode_PN (PN, PN_Len, Out_Packet.Data, PN_Offset, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      declare
         Final_Len : constant Natural  := Min_Plain_Len;
         AAD_End   : constant Positive := PN_Offset + PN_Len - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         CT_End    : constant Positive := CT_Start + Final_Len - 1;
         AAD_Buf   : constant Byte_Array (1 .. AAD_End) := Out_Packet.Data (1 .. AAD_End);
      begin
         Nonce := Compute_Nonce (Keys.IV, PN);
         if Plain_Frames'Length = Final_Len then
            Seal_With_Keys
              (Keys       => Keys,
               Nonce      => Nonce,
               AAD        => AAD_Buf,
               Plaintext  => Plain_Frames,
               Ciphertext => Out_Packet.Data (CT_Start .. CT_End),
               Tag        => Tag);
         else
            declare
               Plain_Buf : Byte_Array (1 .. Final_Len) := [others => 0];
            begin
               for I in 0 .. Plain_Frames'Length - 1 loop
                  pragma Loop_Invariant (True);
                  Plain_Buf (1 + I) := Plain_Frames (Plain_Frames'First + I);
               end loop;
               Seal_With_Keys
                 (Keys       => Keys,
                  Nonce      => Nonce,
                  AAD        => AAD_Buf,
                  Plaintext  => Plain_Buf,
                  Ciphertext => Out_Packet.Data (CT_Start .. CT_End),
                  Tag        => Tag);
            end;
         end if;
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant
              (Out_Packet.Data (1 .. 1 + DCID.Length) =
                 Out_Packet.Data'Loop_Entry (1 .. 1 + DCID.Length));
            Out_Packet.Data (CT_End + I) := Tag (I);
         end loop;
      end;

      declare
         Hdr_1 : constant Byte := Out_Packet.Data (1) with Ghost;
      begin
         Apply_Header_Protection_Keys
           (Keys           => Keys,
            Is_Long_Header => False,
            PN_Offset      => PN_Offset,
            PN_Len         => PN_Len,
            Buf            => Out_Packet.Data,
            Packet_Len     => Total_Len,
            Status         => St);
         if St = Ok then
            pragma Assert ((Out_Packet.Data (1) and 16#E0#) = (Hdr_1 and 16#E0#));
         end if;
      end;

      if St /= Ok then
         Status := St;
         return;
      end if;

      Out_Packet.Length := Total_Len;
      Status            := Ok;
   end Build_Protected_Short_Into;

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
   is
   begin
      Out_Packet := Empty_Datagram;
      Build_Protected_Short_Into
        (DCID, Spin_Bit, Key_Phase, PN, PN_Len, Plain_Frames, Keys, Out_Packet, Status,
         Grease_Fixed_Bit => Grease_Fixed_Bit);
      if Status /= Ok then
         Out_Packet := Empty_Datagram;
      end if;
   end Build_Protected_Short;

   procedure Parse_Protected_Short_Into
     (Wire                    : Datagram;
      Expected_DCID_Len       : CID_Length;
      Keys                    : QUIC_Keys;
      Largest_PN              : Packet_Number_Value;
      Has_Largest             : Boolean;
      Result                  : in out Parsed_Short;
      Status                  : out Status_Code;
      Allow_Greased_Fixed_Bit : Boolean := False)
   is
      SH           : Short_Header_Info;
      C            : Natural;
      St           : Status_Code;
      PN_Offset    : Buffer_Index;
      Unmasked_PNL : PN_Length;
      Trunc_PN     : U32;
      Full_PN      : Packet_Number_Value;
      Nonce        : GCM_Nonce;
      Tag          : GCM_Tag;
      Sample       : AES128_Block;
      Mask         : HP_Mask;
      Hdr_Work     : Byte_Array (1 .. 25) := [others => 0];
      Plain_Len    : Natural;
   begin
      Result.Payload.Length := 0;

      if Wire.Length < 1 + Expected_DCID_Len + 20 then
         Status := Buffer_Too_Small;
         return;
      end if;

      if Allow_Greased_Fixed_Bit then
         Decode_Short_Header_Greased (Wire.Data, 1, Wire.Length, Expected_DCID_Len, SH, C, St);
      else
         Decode_Short_Header (Wire.Data, 1, Wire.Length, Expected_DCID_Len, SH, C, St);
      end if;
      if St /= Ok then
         Status := St;
         return;
      end if;
      PN_Offset := 1 + C;

      --  Zero-copy HP removal: unmask only the <=25-byte header + PN into Hdr_Work
      if PN_Offset > 22 or else PN_Offset + 4 + 16 - 1 > Wire.Length then
         Status := Buffer_Too_Small;
         return;
      end if;

      for I in 1 .. 16 loop
         pragma Loop_Invariant (True);
         Sample (I) := Wire.Data (PN_Offset + 4 + I - 1);
      end loop;
      Mask := Compute_HP_Mask_Keys (Keys, Sample);

      for I in 1 .. PN_Offset + 3 loop
         pragma Loop_Invariant (PN_Offset <= 22);
         Hdr_Work (I) := Wire.Data (I);
      end loop;
      Hdr_Work (1) := Hdr_Work (1) xor (Mask (1) and 16#1F#);

      if (Hdr_Work (1) and 16#18#) /= 0 then
         Status := Invalid_Header;
         return;
      end if;

      Unmasked_PNL := PN_Length (1 + Natural (Hdr_Work (1) and 16#03#));
      for I in 1 .. Unmasked_PNL loop
         pragma Loop_Invariant
           (PN_Offset <= 22
            and then (Hdr_Work (1) and 16#18#) = 0
            and then Unmasked_PNL = 1 + Natural (Hdr_Work (1) and 16#03#));
         Hdr_Work (PN_Offset + I - 1) :=
           Hdr_Work (PN_Offset + I - 1) xor Mask (1 + I);
      end loop;

      SH.Key_Phase     := (Hdr_Work (1) and 16#04#) /= 0;
      SH.Type_Specific := Hdr_Work (1) and 16#1B#;

      Decode_PN_Truncated (Hdr_Work, PN_Offset, PN_Offset + Unmasked_PNL - 1, Unmasked_PNL, Trunc_PN, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      Full_PN := Reconstruct_PN (Largest_PN, Has_Largest, Trunc_PN, Unmasked_PNL);

      Plain_Len := Wire.Length - PN_Offset + 1 - Unmasked_PNL - Tag_Size;

      declare
         Dec_Len   : constant Natural  := Plain_Len;
         AAD_End   : constant Positive := PN_Offset + Unmasked_PNL - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         Tag_Start : constant Positive := CT_Start + Dec_Len;
      begin
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant (True);
            Tag (I) := Wire.Data (Tag_Start + I - 1);
         end loop;

         Nonce := Compute_Nonce (Keys.IV, Full_PN);
         Open_With_Keys
           (Keys       => Keys,
            Nonce      => Nonce,
            AAD        => Hdr_Work (1 .. AAD_End),
            Ciphertext => Wire.Data (CT_Start .. CT_Start + Dec_Len - 1),
            Tag        => Tag,
            Plaintext  => Result.Payload.Data (1 .. Dec_Len),
            Status     => St);

         if St /= Ok then
            Status := St;
            return;
         end if;

         Result.Payload.Length := Dec_Len;
      end;

      Result.Header        := SH;
      Result.Packet_Number := Full_PN;
      Result.PN_Len        := Unmasked_PNL;
      Status               := Ok;
   end Parse_Protected_Short_Into;

   procedure Parse_Protected_Short
     (Wire                    : Datagram;
      Expected_DCID_Len       : CID_Length;
      Keys                    : QUIC_Keys;
      Largest_PN              : Packet_Number_Value;
      Has_Largest             : Boolean;
      Result                  : out Parsed_Short;
      Status                  : out Status_Code;
      Allow_Greased_Fixed_Bit : Boolean := False)
   is
   begin
      Result := Empty_Parsed_Short;
      Parse_Protected_Short_Into
        (Wire, Expected_DCID_Len, Keys, Largest_PN, Has_Largest, Result, Status,
         Allow_Greased_Fixed_Bit => Allow_Greased_Fixed_Bit);
      if Status /= Ok then
         Result := Empty_Parsed_Short;
      end if;
   end Parse_Protected_Short;

end Sparquic.Protected_Packet;
