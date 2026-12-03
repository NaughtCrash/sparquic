pragma SPARK_Mode (On);

with Sparquic.VarInt;  use Sparquic.VarInt;
with Sparquic.SHA256;  use Sparquic.SHA256;
with Sparquic.AES_GCM; use Sparquic.AES_GCM;

package body Sparquic.Initial_Packet is

   --  RFC 9001 Section 5.8: Fixed QUIC v1 Retry Integrity Key & Nonce
   Retry_Integrity_Key : constant AES128_Key :=
     [16#BE#, 16#0C#, 16#69#, 16#0B#, 16#9F#, 16#66#, 16#57#, 16#5A#,
      16#1D#, 16#76#, 16#6B#, 16#54#, 16#E3#, 16#68#, 16#C8#, 16#4E#];

   Retry_Integrity_Nonce : constant GCM_Nonce :=
     [16#46#, 16#15#, 16#99#, 16#D3#, 16#5D#, 16#63#,
      16#2B#, 16#F2#, 16#23#, 16#98#, 16#25#, 16#BB#];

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
   is
      LH            : constant Long_Header_Info :=
        (Packet_Type   => Initial,
         Version       => Version,
         DCID          => DCID,
         SCID          => SCID,
         Type_Specific => Byte (PN_Len - 1));
      LH_Len        : constant Positive := Long_Header_Size (LH);
      Tok_Var_Len   : constant VarInt_Length := Encoded_Length (VarInt_Value (Token.Length));
      Prefix_Len    : constant Positive := LH_Len + Tok_Var_Len + Token.Length;
      Min_Plain_Len : Natural := Plain_Frames'Length;
      --  Ensure sample (4 bytes after PN start + 16 bytes) fits: PN_Len + Plain + Tag >= 20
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

      --  RFC 9001 Section 5.4.2: ensure PN_Len + Plaintext + 16 >= 20 (so sample is in bounds)
      if PN_Len + Min_Plain_Len + Tag_Size < 20 then
         Min_Plain_Len := 20 - PN_Len - Tag_Size;
      end if;

      --  Optional RFC 9000 Section 14.1 padding to >= 1200 bytes
      if Pad_To_1200 then
         declare
            --  2-byte VarInt covers lengths 64 .. 16383
            Est_Overhead : constant Positive := Prefix_Len + 2 + PN_Len + Tag_Size;
         begin
            if Est_Overhead + Min_Plain_Len < Min_QUIC_Initial_Size then
               Min_Plain_Len := Min_QUIC_Initial_Size - Est_Overhead;
            end if;
         end;
      end if;

      if Min_Plain_Len > Max_Datagram_Size - Tag_Size - PN_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Payload_Field := PN_Len + Min_Plain_Len + Tag_Size;
      Len_Var_Len   := Encoded_Length (VarInt_Value (Payload_Field));
      Total_Len     := Prefix_Len + Len_Var_Len + Payload_Field;

      if Total_Len > Max_Datagram_Size or else Total_Len < 27 then
         Status := Buffer_Too_Small;
         return;
      end if;

      --  1. Encode Long Header
      Encode_Long_Header (LH, Out_Packet.Data, 1, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := 1 + W;

      --  2. Encode Token Length + Token Bytes
      Encode (VarInt_Value (Token.Length), Out_Packet.Data, Pos, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := Pos + W;

      for I in 1 .. Token.Length loop
         pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
         Out_Packet.Data (Pos + I - 1) := Token.Data (I);
      end loop;
      Pos := Pos + Token.Length;

      --  3. Encode Payload Length VarInt (PN_Len + Plaintext + Tag)
      Encode (VarInt_Value (Payload_Field), Out_Packet.Data, Pos, W, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;
      Pos := Pos + W;

      --  4. Encode unprotected Packet Number
      PN_Offset := Pos;
      Encode_PN (PN, PN_Len, Out_Packet.Data, PN_Offset, St);
      if St /= Ok then
         Out_Packet := Empty_Datagram;
         Status     := St;
         return;
      end if;

      --  5. Prepare padded plaintext and AEAD-Seal with AAD = header through PN
      declare
         Final_Len : constant Natural  := Min_Plain_Len;
         AAD_End   : constant Positive := PN_Offset + PN_Len - 1;
         CT_Start  : constant Positive := AAD_End + 1;
         CT_End    : constant Positive := CT_Start + Final_Len - 1;
         Plain_Buf : Byte_Array (1 .. Final_Len) := [others => 0];
         CT_Buf    : Byte_Array (1 .. Final_Len);
      begin
         for I in 0 .. Plain_Frames'Length - 1 loop
            Plain_Buf (1 + I) := Plain_Frames (Plain_Frames'First + I);
         end loop;

         Nonce := Compute_Nonce (Keys.IV, PN);
         Seal
           (Key        => Keys.Key,
            Nonce      => Nonce,
            AAD        => Out_Packet.Data (1 .. AAD_End),
            Plaintext  => Plain_Buf,
            Ciphertext => CT_Buf,
            Tag        => Tag);

         for I in 1 .. Final_Len loop
            pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
            Out_Packet.Data (CT_Start + I - 1) := CT_Buf (I);
         end loop;
         for I in 1 .. Tag_Size loop
            pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
            Out_Packet.Data (CT_End + I) := Tag (I);
         end loop;
      end;

      --  6. Apply RFC 9001 Section 5.4 Header Protection
      Out_Packet.Length := Total_Len;
      declare
         Hdr_1 : constant Byte := Out_Packet.Data (1) with Ghost;
      begin
         Apply_Header_Protection
           (HP_Key         => Keys.HP,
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
   end Build_Protected_Initial;

   procedure Parse_Protected_Initial
     (Wire        : Datagram;
      Keys        : QUIC_Keys;
      Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Result      : out Parsed_Initial;
      Status      : out Status_Code)
   is
      Work          : Datagram_Buffer := Wire.Data;
      LH            : Long_Header_Info;
      Pos           : Positive;
      C             : Natural;
      St            : Status_Code;
      Tok_Len_V     : VarInt_Value;
      Tok_Len       : Token_Length;
      Pay_Len_V     : VarInt_Value;
      Pay_Len       : Natural;
      PN_Offset     : Positive;
      Packet_End    : Natural;
      Unmasked_PNL  : PN_Length;
      Trunc_PN      : U32;
      Full_PN       : Packet_Number_Value;
      Nonce         : GCM_Nonce;
      Tag           : GCM_Tag;
      Plain_Len     : Natural;
   begin
      Result := Empty_Parsed_Initial;

      if Wire.Length < 27 then
         Status := Buffer_Too_Small;
         return;
      end if;

      --  1. Decode Long Header (protected first byte still has Form=1, Fixed=1, Type=Initial)
      Decode_Long_Header (Work, 1, Wire.Length, LH, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      if LH.Packet_Type /= Initial or else not Is_Supported_QUIC_Version (LH.Version) then
         Status := Invalid_Header;
         return;
      end if;
      Pos := 1 + C;

      --  2. Decode Token Length + Token Bytes
      Decode (Work, Pos, Wire.Length, Tok_Len_V, C, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      if Tok_Len_V > U64 (Max_Token_Length) then
         Status := Invalid_Length;
         return;
      end if;
      Tok_Len := Token_Length (Tok_Len_V);
      Pos     := Pos + C;

      if Pos > Wire.Length or else Wire.Length - Pos + 1 < Tok_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Result.Token.Length := Tok_Len;
      for I in 1 .. Tok_Len loop
         Result.Token.Data (I) := Work (Pos + I - 1);
      end loop;
      Pos := Pos + Tok_Len;

      --  3. Decode Payload Length VarInt
      Decode (Work, Pos, Wire.Length, Pay_Len_V, C, St);
      if St /= Ok then
         Result := Empty_Parsed_Initial;
         Status := St;
         return;
      end if;
      Pos := Pos + C;

      if Pay_Len_V < 20 or else Pos > Wire.Length
        or else Pay_Len_V > U64 (Wire.Length - Pos + 1)
      then
         Result := Empty_Parsed_Initial;
         Status := Invalid_Length;
         return;
      end if;

      Pay_Len    := Natural (Pay_Len_V);
      pragma Assert (Pay_Len <= Wire.Length - Pos + 1);
      PN_Offset  := Pos;
      Packet_End := PN_Offset + Pay_Len - 1;

      if Packet_End < 27 then
         Result := Empty_Parsed_Initial;
         Status := Invalid_Length;
         return;
      end if;

      --  4. Remove RFC 9001 Section 5.4 Header Protection
      Remove_Header_Protection
        (HP_Key         => Keys.HP,
         Is_Long_Header => True,
         PN_Offset      => PN_Offset,
         Buf            => Work,
         Packet_Len     => Packet_End,
         PN_Len         => Unmasked_PNL,
         Status         => St);
      if St /= Ok then
         Result := Empty_Parsed_Initial;
         Status := St;
         return;
      end if;

      --  Check reserved bits (RFC 9000 Section 17.2: bits 0x0C must be 0 after unmasking)
      if (Work (1) and 16#0C#) /= 0 then
         Result := Empty_Parsed_Initial;
         Status := Invalid_Header;
         return;
      end if;
      LH.Type_Specific := Work (1) and 16#0F#;

      --  5. Decode & reconstruct full Packet Number
      Decode_PN_Truncated (Work, PN_Offset, Packet_End, Unmasked_PNL, Trunc_PN, St);
      if St /= Ok then
         Result := Empty_Parsed_Initial;
         Status := St;
         return;
      end if;
      Full_PN := Reconstruct_PN (Largest_PN, Has_Largest, Trunc_PN, Unmasked_PNL);

      --  6. Decrypt & authenticate payload with AES-128-GCM
      if Pay_Len < Unmasked_PNL + Tag_Size then
         Result := Empty_Parsed_Initial;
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
         Open
           (Key        => Keys.Key,
            Nonce      => Nonce,
            AAD        => Work (1 .. AAD_End),
            Ciphertext => Work (CT_Start .. CT_Start + Dec_Len - 1),
            Tag        => Tag,
            Plaintext  => Plain_Buf,
            Status     => St);

         if St /= Ok then
            Result := Empty_Parsed_Initial;
            Status := St;
            return;
         end if;

         Result.Payload.Length := Dec_Len;
         for I in 1 .. Dec_Len loop
            Result.Payload.Data (I) := Plain_Buf (I);
         end loop;
      end;

      Result.Header        := LH;
      Result.Packet_Number := Full_PN;
      Result.PN_Len        := Unmasked_PNL;
      Result.Packet_Bytes  := Packet_End;
      Status               := Ok;
   end Parse_Protected_Initial;

   function Compute_Retry_MAC
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Issued_Sec    : U64) return SHA256_Digest
   is
      Msg : Byte_Array (1 .. 80) := [others => 0];
      Pos : Positive;
   begin
      if Client_Peer.Addr.Family = IPv4 then
         Msg (1) := 4;
         for I in 1 .. 4 loop
            Msg (1 + I) := Client_Peer.Addr.V4 (I);
         end loop;
         Pos := 6;
      else
         Msg (1) := 6;
         for I in 1 .. 16 loop
            Msg (1 + I) := Client_Peer.Addr.V6 (I);
         end loop;
         Pos := 18;
      end if;
      Msg (Pos)     := Byte (Client_Peer.Port / 256);
      Msg (Pos + 1) := Byte (Client_Peer.Port mod 256);
      Pos           := Pos + 2;

      Msg (Pos) := Byte (Retry_SCID.Length);
      Pos       := Pos + 1;
      for I in 1 .. Retry_SCID.Length loop
         pragma Loop_Invariant (Pos <= 21);
         Msg (Pos + I - 1) := Retry_SCID.Data (I);
      end loop;
      Pos := Pos + Retry_SCID.Length;

      Msg (Pos) := Byte (Original_DCID.Length);
      Pos       := Pos + 1;
      for I in 1 .. Original_DCID.Length loop
         pragma Loop_Invariant (Pos <= 42);
         Msg (Pos + I - 1) := Original_DCID.Data (I);
      end loop;
      Pos := Pos + Original_DCID.Length;

      for I in 0 .. 7 loop
         pragma Loop_Invariant (Pos <= 62);
         Msg (Pos + I) := Byte ((Issued_Sec / (2**(8 * (7 - I)))) mod 256);
      end loop;
      Pos := Pos + 8;

      return HMAC (Secret, Msg (1 .. Pos - 1));
   end Compute_Retry_MAC;

   procedure Build_Retry_Token
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Out_Token     : out Initial_Token;
      Issued_Sec    : U64 := 0)
   is
      MAC : SHA256_Digest;
   begin
      Out_Token        := Empty_Token;
      Out_Token.Length := 25 + Original_DCID.Length;
      Out_Token.Data (1) := Byte (Original_DCID.Length);
      for I in 1 .. Original_DCID.Length loop
         pragma Loop_Invariant
           (Out_Token.Length = 25 + Original_DCID.Length
            and then Out_Token.Data (1) = Byte (Original_DCID.Length)
            and then (for all J in 1 .. I - 1 =>
                        Out_Token.Data (1 + J) = Original_DCID.Data (J)));
         Out_Token.Data (1 + I) := Original_DCID.Data (I);
      end loop;
      for I in 0 .. 7 loop
         pragma Loop_Invariant
           (Out_Token.Length = 25 + Original_DCID.Length
            and then Out_Token.Data (1) = Byte (Original_DCID.Length)
            and then (for all J in 1 .. Original_DCID.Length =>
                        Out_Token.Data (1 + J) = Original_DCID.Data (J))
            and then (for all J in 0 .. I - 1 =>
                        Out_Token.Data (2 + Original_DCID.Length + J) =
                          Byte ((Issued_Sec / (2**(8 * (7 - J)))) mod 256)));
         Out_Token.Data (2 + Original_DCID.Length + I) :=
           Byte ((Issued_Sec / (2**(8 * (7 - I)))) mod 256);
      end loop;
      MAC := Compute_Retry_MAC (Secret, Client_Peer, Retry_SCID, Original_DCID, Issued_Sec);
      for I in 1 .. 16 loop
         pragma Loop_Invariant
           (Out_Token.Length = 25 + Original_DCID.Length
            and then Out_Token.Data (1) = Byte (Original_DCID.Length)
            and then (for all J in 1 .. Original_DCID.Length =>
                        Out_Token.Data (1 + J) = Original_DCID.Data (J))
            and then (for all J in 0 .. 7 =>
                        Out_Token.Data (2 + Original_DCID.Length + J) =
                          Byte ((Issued_Sec / (2**(8 * (7 - J)))) mod 256))
            and then (for all J in 1 .. I - 1 =>
                        Out_Token.Data (9 + Original_DCID.Length + J) = MAC (J)));
         Out_Token.Data (9 + Original_DCID.Length + I) := MAC (I);
      end loop;
   end Build_Retry_Token;

   procedure Verify_Retry_Token
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      In_Token      : Initial_Token;
      Original_DCID : out Connection_ID;
      Valid         : out Boolean;
      Now_Sec       : U64 := 0;
      Max_Age_Sec   : U64 := 30)
   is
      ODCID_Len  : Natural;
      Issued_Sec : U64 := 0;
      MAC        : SHA256_Digest;
      Diff       : Byte := 0;
   begin
      Original_DCID := Empty_CID;
      Valid         := False;

      if In_Token.Length < 25 then
         return;
      end if;

      ODCID_Len := Natural (In_Token.Data (1));
      if ODCID_Len > Max_CID_Length or else In_Token.Length /= 25 + ODCID_Len then
         return;
      end if;

      Original_DCID.Length := ODCID_Len;
      for I in 1 .. ODCID_Len loop
         pragma Loop_Invariant
           (Original_DCID.Length = ODCID_Len
            and then (for all J in 1 .. I - 1 =>
                        Original_DCID.Data (J) = In_Token.Data (1 + J)));
         Original_DCID.Data (I) := In_Token.Data (1 + I);
      end loop;

      for I in 0 .. 7 loop
         pragma Loop_Invariant (ODCID_Len <= Max_CID_Length);
         Issued_Sec := Issued_Sec * 256 + U64 (In_Token.Data (2 + ODCID_Len + I));
      end loop;

      MAC := Compute_Retry_MAC (Secret, Client_Peer, Retry_SCID, Original_DCID, Issued_Sec);
      for I in 1 .. 16 loop
         pragma Loop_Invariant (True);
         Diff := Diff or (In_Token.Data (9 + ODCID_Len + I) xor MAC (I));
      end loop;

      if Diff = 0
        and then Now_Sec >= Issued_Sec
        and then Now_Sec - Issued_Sec <= Max_Age_Sec
      then
         Valid := True;
      else
         Original_DCID := Empty_CID;
      end if;
   end Verify_Retry_Token;

   procedure Lemma_Retry_Token_Roundtrip
     (Secret        : Retry_Secret_Key;
      Client_Peer   : Endpoint;
      Retry_SCID    : Connection_ID;
      Original_DCID : Connection_ID;
      Issued_Sec    : U64;
      Now_Sec       : U64;
      Max_Age_Sec   : U64)
   is
      Tok : Initial_Token;
      Rec : Connection_ID;
      Ok  : Boolean;
   begin
      Build_Retry_Token
        (Secret, Client_Peer, Retry_SCID, Original_DCID, Tok, Issued_Sec);
      Verify_Retry_Token
        (Secret, Client_Peer, Retry_SCID, Tok, Rec, Ok, Now_Sec, Max_Age_Sec);
   end Lemma_Retry_Token_Roundtrip;

   --  RFC 9369 Section 3.3.3 Retry Integrity AEAD Key & Nonce (QUIC v2)
   Retry_Integrity_Key_V2 : constant AES128_Key :=
     [16#8F#, 16#B4#, 16#B0#, 16#1B#, 16#56#, 16#AC#, 16#48#, 16#E2#,
      16#60#, 16#FB#, 16#CB#, 16#CE#, 16#AD#, 16#7C#, 16#CC#, 16#92#];
   Retry_Integrity_Nonce_V2 : constant GCM_Nonce :=
     [16#D8#, 16#69#, 16#69#, 16#BC#, 16#2D#, 16#7C#, 16#6D#, 16#99#,
      16#90#, 16#EF#, 16#B0#, 16#4A#];

   procedure Build_Retry_Packet
     (Original_DCID : Connection_ID;
      Client_SCID   : Connection_ID;
      Retry_SCID    : Connection_ID;
      Token         : Initial_Token;
      Out_Packet    : out Datagram;
      Status        : out Status_Code;
      Version       : U32 := QUIC_Version_1)
   is
      LH : constant Long_Header_Info :=
        (Packet_Type   => Retry,
         Version       => Version,
         DCID          => Client_SCID,
         SCID          => Retry_SCID,
         Type_Specific => 0);
      Hdr_W      : Natural;
      Hdr_Tok_L  : Natural;
      Pseudo_Len : Natural;
      Pseudo     : Byte_Array (1 .. 256) := [others => 0];
      Empty_PT   : constant Byte_Array (1 .. 0) := [others => 0];
      Tag        : GCM_Tag;
      St         : Status_Code;
      RKey       : constant AES128_Key :=
        (if Version = QUIC_Version_2 then Retry_Integrity_Key_V2 else Retry_Integrity_Key);
      RNonce     : constant GCM_Nonce :=
        (if Version = QUIC_Version_2 then Retry_Integrity_Nonce_V2 else Retry_Integrity_Nonce);
   begin
      Out_Packet := Empty_Datagram;

      Encode_Long_Header (LH, Out_Packet.Data, 1, Hdr_W, St);
      if St /= Ok or else Hdr_W + Token.Length + 16 > Max_Datagram_Size then
         Out_Packet := Empty_Datagram;
         Status     := Buffer_Too_Small;
         return;
      end if;

      for I in 1 .. Token.Length loop
         pragma Loop_Invariant (Hdr_W + Token.Length + 16 <= Max_Datagram_Size);
         pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
         Out_Packet.Data (Hdr_W + I) := Token.Data (I);
      end loop;
      Hdr_Tok_L  := Hdr_W + Token.Length;
      Pseudo_Len := 1 + Original_DCID.Length + Hdr_Tok_L;

      if Pseudo_Len > Pseudo'Last then
         Out_Packet := Empty_Datagram;
         Status     := Buffer_Too_Small;
         return;
      end if;

      --  RFC 9001 Section 5.8 / RFC 9369 3.3.3 Retry Pseudo-Packet
      Pseudo (1) := Byte (Original_DCID.Length);
      for I in 1 .. Original_DCID.Length loop
         pragma Loop_Invariant (Pseudo_Len <= Pseudo'Last);
         Pseudo (1 + I) := Original_DCID.Data (I);
      end loop;
      for I in 1 .. Hdr_Tok_L loop
         pragma Loop_Invariant (Pseudo_Len <= Pseudo'Last);
         Pseudo (1 + Original_DCID.Length + I) := Out_Packet.Data (I);
      end loop;

      Seal
        (Key        => RKey,
         Nonce      => RNonce,
         AAD        => Pseudo (1 .. Pseudo_Len),
         Plaintext  => Empty_PT,
         Ciphertext => Out_Packet.Data (Hdr_Tok_L + 1 .. Hdr_Tok_L),
         Tag        => Tag);

      for I in 1 .. 16 loop
         pragma Loop_Invariant (Hdr_Tok_L + 16 <= Max_Datagram_Size);
         pragma Loop_Invariant (Out_Packet.Data (1 .. 5) = Out_Packet.Data'Loop_Entry (1 .. 5));
         Out_Packet.Data (Hdr_Tok_L + I) := Tag (I);
      end loop;

      Out_Packet.Length := Hdr_Tok_L + 16;
      Status            := Ok;
   end Build_Retry_Packet;

end Sparquic.Initial_Packet;
