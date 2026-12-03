pragma SPARK_Mode (On);

with Interfaces;

package body Sparquic.Crypto is

   procedure Derive_Packet_Keys_384
     (Secret : SHA384_Digest;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   is
      Dummy_H   : AES128_Block;
      Key_Label : constant String := (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key);
      IV_Label  : constant String := (if Is_V2 then Label_QUIC_V2_IV  else Label_QUIC_V1_IV);
      HP_Label  : constant String := (if Is_V2 then Label_QUIC_V2_HP  else Label_QUIC_V1_HP);
   begin
      Keys            := Zero_Keys;
      Keys.Alg        := AEAD_AES_256_GCM;
      Keys.Is_V2      := Is_V2;
      Keys.Secret_384 := Secret;
      HKDF_Expand_Label_384 (Secret, IV_Label,  Keys.IV);
      HKDF_Expand_Label_384 (Secret, Key_Label, Keys.Key_256);
      HKDF_Expand_Label_384 (Secret, HP_Label,  Keys.HP_256);
      Keys.Key := Keys.Key_256 (1 .. 16);
      Keys.HP  := Keys.HP_256 (1 .. 16);
      AES_Expand (Keys.Key_256, Keys.AES_RK, Keys.GCM_H);
      AES_Expand (Keys.HP_256,  Keys.HP_RK,  Dummy_H);
   end Derive_Packet_Keys_384;

   procedure Derive_Packet_Keys_Alg
     (Secret : SHA256_Digest;
      Alg    : AEAD_Algorithm;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   is
      Dummy_H : AES128_Block;
   begin
      Keys        := Zero_Keys;
      Keys.Alg    := Alg;
      Keys.Is_V2  := Is_V2;
      Keys.Secret := Secret;
      HKDF_Expand_Label
        (Secret, (if Is_V2 then Label_QUIC_V2_IV else Label_QUIC_V1_IV), Keys.IV);
      if Alg = AEAD_AES_128_GCM then
         HKDF_Expand_Label
           (Secret, (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key), Keys.Key);
         HKDF_Expand_Label
           (Secret, (if Is_V2 then Label_QUIC_V2_HP else Label_QUIC_V1_HP), Keys.HP);
         AES_Expand (Keys.Key, Keys.AES_RK, Keys.GCM_H);
         AES_Expand (Keys.HP,  Keys.HP_RK,  Dummy_H);
      else
         HKDF_Expand_Label
           (Secret, (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key), Keys.Key_256);
         HKDF_Expand_Label
           (Secret, (if Is_V2 then Label_QUIC_V2_HP else Label_QUIC_V1_HP), Keys.HP_256);
         Keys.Key := Keys.Key_256 (1 .. 16);
         Keys.HP  := Keys.HP_256 (1 .. 16);
      end if;
   end Derive_Packet_Keys_Alg;

   procedure Derive_Packet_Keys
     (Secret : SHA256_Digest;
      Keys   : out QUIC_Keys)
   is
   begin
      Derive_Packet_Keys_Alg (Secret, AEAD_AES_128_GCM, Keys);
   end Derive_Packet_Keys;

   function Initial_Secret_Of
     (Version     : U32;
      Client_DCID : Connection_ID) return SHA256_Digest
   is
      Salt : constant Byte_Array (1 .. 20) :=
        (if Version = QUIC_Version_2 then QUIC_V2_Initial_Salt else QUIC_V1_Initial_Salt);
   begin
      return HKDF_Extract
        (Salt => Salt,
         IKM  => Client_DCID.Data (1 .. Client_DCID.Length));
   end Initial_Secret_Of;

   procedure Derive_Initial_Keys_Version
     (Version     : U32;
      Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   is
      Is_V2          : constant Boolean := Version = QUIC_Version_2;
      Initial_Secret : constant SHA256_Digest := Initial_Secret_Of (Version, Client_DCID);
      Client_Secret  : SHA256_Digest;
      Server_Secret  : SHA256_Digest;
   begin
      HKDF_Expand_Label (Initial_Secret, Label_Client_In, Client_Secret);
      HKDF_Expand_Label (Initial_Secret, Label_Server_In, Server_Secret);

      Derive_Packet_Keys_Alg (Client_Secret, AEAD_AES_128_GCM, Client_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_Alg (Server_Secret, AEAD_AES_128_GCM, Server_Keys, Is_V2 => Is_V2);
   end Derive_Initial_Keys_Version;

   procedure Derive_Initial_Keys
     (Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   is
   begin
      Derive_Initial_Keys_Version (QUIC_Version_1, Client_DCID, Client_Keys, Server_Keys);
   end Derive_Initial_Keys;

   function Compute_Nonce
     (IV : GCM_Nonce;
      PN : Packet_Number_Value) return GCM_Nonce
   is
      Result : GCM_Nonce := IV;
   begin
      for I in 0 .. 7 loop
         pragma Loop_Invariant
           ((for all J in 1 .. 4 => Result (J) = IV (J))
            and then (for all J in 0 .. I - 1 =>
                        Result (12 - J) = (IV (12 - J) xor Spec_PN_Byte (PN, J)))
            and then (for all J in I .. 7 => Result (12 - J) = IV (12 - J)));
         declare
            Raw_B : constant Byte :=
              Byte (U64 (Interfaces.Shift_Right (Interfaces.Unsigned_64 (PN), 8 * I)) and 16#FF#);
         begin
            pragma Assert (Raw_B = Spec_PN_Byte (PN, I));
            Result (12 - I) := Result (12 - I) xor Raw_B;
         end;
      end loop;
      return Result;
   end Compute_Nonce;

   procedure Lemma_Nonce_Injective
     (IV       : GCM_Nonce;
      PN1, PN2 : Packet_Number_Value)
   is
      N1 : constant GCM_Nonce := Compute_Nonce (IV, PN1);
      N2 : constant GCM_Nonce := Compute_Nonce (IV, PN2);
   begin
      if N1 = N2 then
         pragma Assert (N1 (12) = N2 (12) and then Spec_PN_Byte (PN1, 0) = Spec_PN_Byte (PN2, 0));
         pragma Assert (N1 (11) = N2 (11) and then Spec_PN_Byte (PN1, 1) = Spec_PN_Byte (PN2, 1));
         pragma Assert (N1 (10) = N2 (10) and then Spec_PN_Byte (PN1, 2) = Spec_PN_Byte (PN2, 2));
         pragma Assert (N1 (9)  = N2 (9)  and then Spec_PN_Byte (PN1, 3) = Spec_PN_Byte (PN2, 3));
         pragma Assert (N1 (8)  = N2 (8)  and then Spec_PN_Byte (PN1, 4) = Spec_PN_Byte (PN2, 4));
         pragma Assert (N1 (7)  = N2 (7)  and then Spec_PN_Byte (PN1, 5) = Spec_PN_Byte (PN2, 5));
         pragma Assert (N1 (6)  = N2 (6)  and then Spec_PN_Byte (PN1, 6) = Spec_PN_Byte (PN2, 6));
         pragma Assert (N1 (5)  = N2 (5)  and then Spec_PN_Byte (PN1, 7) = Spec_PN_Byte (PN2, 7));
         pragma Assert
           (PN1 =
              U64 (Spec_PN_Byte (PN1, 0))
              + U64 (Spec_PN_Byte (PN1, 1)) * 2**8
              + U64 (Spec_PN_Byte (PN1, 2)) * 2**16
              + U64 (Spec_PN_Byte (PN1, 3)) * 2**24
              + U64 (Spec_PN_Byte (PN1, 4)) * 2**32
              + U64 (Spec_PN_Byte (PN1, 5)) * 2**40
              + U64 (Spec_PN_Byte (PN1, 6)) * 2**48
              + U64 (Spec_PN_Byte (PN1, 7)) * 2**56);
         pragma Assert
           (PN2 =
              U64 (Spec_PN_Byte (PN2, 0))
              + U64 (Spec_PN_Byte (PN2, 1)) * 2**8
              + U64 (Spec_PN_Byte (PN2, 2)) * 2**16
              + U64 (Spec_PN_Byte (PN2, 3)) * 2**24
              + U64 (Spec_PN_Byte (PN2, 4)) * 2**32
              + U64 (Spec_PN_Byte (PN2, 5)) * 2**40
              + U64 (Spec_PN_Byte (PN2, 6)) * 2**48
              + U64 (Spec_PN_Byte (PN2, 7)) * 2**56);
         pragma Assert (False);
      end if;
   end Lemma_Nonce_Injective;

   function Compute_HP_Mask
     (HP_Key : AES128_Key;
      Sample : AES128_Block) return HP_Mask
   is
      Encrypted : constant AES128_Block := Encrypt_Block (HP_Key, Sample);
   begin
      return Encrypted (1 .. 5);
   end Compute_HP_Mask;

   function Compute_HP_Mask_Keys
     (Keys   : QUIC_Keys;
      Sample : AES128_Block) return HP_Mask
   is
   begin
      if Keys.Alg = AEAD_AES_128_GCM then
         declare
            Enc : constant AES128_Block := AES_ECB_Block (Keys.HP_RK, 10, Sample);
         begin
            return Enc (1 .. 5);
         end;
      elsif Keys.Alg = AEAD_AES_256_GCM then
         declare
            Enc : constant AES128_Block := AES_ECB_Block (Keys.HP_RK, 14, Sample);
         begin
            return Enc (1 .. 5);
         end;
      else
         return Header_Protection_Mask (Keys.HP_256, Sample);
      end if;
   end Compute_HP_Mask_Keys;

   procedure Seal_With_Keys
     (Keys       : QUIC_Keys;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   is
   begin
      if Keys.Alg = AEAD_AES_128_GCM then
         Sparquic.AES_GCM.Seal_RK (Keys.AES_RK, 10, Keys.GCM_H, Nonce, AAD, Plaintext, Ciphertext, Tag);
      elsif Keys.Alg = AEAD_AES_256_GCM then
         Sparquic.AES_GCM.Seal_RK (Keys.AES_RK, 14, Keys.GCM_H, Nonce, AAD, Plaintext, Ciphertext, Tag);
      else
         Sparquic.ChaCha20_Poly1305.Seal (Keys.Key_256, Nonce, AAD, Plaintext, Ciphertext, Tag);
      end if;
   end Seal_With_Keys;

   procedure Open_With_Keys
     (Keys       : QUIC_Keys;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
   begin
      if Keys.Alg = AEAD_AES_128_GCM then
         Sparquic.AES_GCM.Open_RK (Keys.AES_RK, 10, Keys.GCM_H, Nonce, AAD, Ciphertext, Tag, Plaintext, Status);
      elsif Keys.Alg = AEAD_AES_256_GCM then
         Sparquic.AES_GCM.Open_RK (Keys.AES_RK, 14, Keys.GCM_H, Nonce, AAD, Ciphertext, Tag, Plaintext, Status);
      else
         Sparquic.ChaCha20_Poly1305.Open (Keys.Key_256, Nonce, AAD, Ciphertext, Tag, Plaintext, Status);
      end if;
   end Open_With_Keys;

   procedure Apply_Header_Protection
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      Status         : out Status_Code)
   is
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Mask    := Compute_HP_Mask (HP_Key, Buf (PN_Offset + 4 .. PN_Offset + 19));
      Buf (1) := Buf (1) xor (Mask (1) and First_Mask);

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = (Buf_Old (1) xor (Mask (1) and First_Mask))
            and then (for all J in 0 .. I =>
                        Buf (PN_Offset + J) = (Buf_Old (PN_Offset + J) xor Mask (2 + J)))
            and then (for all J in PN_Offset + I + 1 .. Buf'Last =>
                        Buf (J) = Buf_Old (J))
            and then (for all J in Buf'Range =>
                        (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Status := Ok;
   end Apply_Header_Protection;

   procedure Apply_Header_Protection_Keys
     (Keys           : QUIC_Keys;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      Status         : out Status_Code)
   is
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Mask    := Compute_HP_Mask_Keys (Keys, Buf (PN_Offset + 4 .. PN_Offset + 19));
      Buf (1) := Buf (1) xor (Mask (1) and First_Mask);

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = (Buf_Old (1) xor (Mask (1) and First_Mask))
            and then (for all J in 0 .. I =>
                        Buf (PN_Offset + J) = (Buf_Old (PN_Offset + J) xor Mask (2 + J)))
            and then (for all J in PN_Offset + I + 1 .. Buf'Last =>
                        Buf (J) = Buf_Old (J))
            and then (for all J in Buf'Range =>
                        (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Status := Ok;
   end Apply_Header_Protection_Keys;

   procedure Remove_Header_Protection
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      PN_Len         : out PN_Length;
      Status         : out Status_Code)
   is
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Unmasked   : Byte;
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      PN_Len := 1;

      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Mask     := Compute_HP_Mask (HP_Key, Buf (PN_Offset + 4 .. PN_Offset + 19));
      Unmasked := Buf (1) xor (Mask (1) and First_Mask);
      Buf (1)  := Unmasked;

      PN_Len := Natural (Unmasked and 16#03#) + 1;

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = Unmasked
            and then (for all J in 0 .. I =>
                        Buf (PN_Offset + J) = (Buf_Old (PN_Offset + J) xor Mask (2 + J)))
            and then (for all J in PN_Offset + I + 1 .. Buf'Last =>
                        Buf (J) = Buf_Old (J))
            and then (for all J in Buf'Range =>
                        (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Status := Ok;
   end Remove_Header_Protection;

   procedure Remove_Header_Protection_Keys
     (Keys           : QUIC_Keys;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      PN_Len         : out PN_Length;
      Status         : out Status_Code)
   is
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Unmasked   : Byte;
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      PN_Len := 1;

      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      Mask     := Compute_HP_Mask_Keys (Keys, Buf (PN_Offset + 4 .. PN_Offset + 19));
      Unmasked := Buf (1) xor (Mask (1) and First_Mask);
      Buf (1)  := Unmasked;

      PN_Len := Natural (Unmasked and 16#03#) + 1;

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = Unmasked
            and then (for all J in 0 .. I =>
                        Buf (PN_Offset + J) = (Buf_Old (PN_Offset + J) xor Mask (2 + J)))
            and then (for all J in PN_Offset + I + 1 .. Buf'Last =>
                        Buf (J) = Buf_Old (J))
            and then (for all J in Buf'Range =>
                        (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Status := Ok;
   end Remove_Header_Protection_Keys;

   procedure Lemma_Header_Protection_Roundtrip
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : Datagram_Buffer;
      Packet_Len     : Datagram_Length)
   is
      Work   : Datagram_Buffer := Buf;
      St1    : Status_Code;
      St2    : Status_Code;
      Out_PL : PN_Length;
      S1     : constant AES128_Block := Buf (PN_Offset + 4 .. PN_Offset + 19);
   begin
      Apply_Header_Protection
        (HP_Key, Is_Long_Header, PN_Offset, PN_Len, Work, Packet_Len, St1);
      pragma Assert (St1 = Ok);
      declare
         Mid : constant Datagram_Buffer := Work;
         S2  : constant AES128_Block := Mid (PN_Offset + 4 .. PN_Offset + 19);
         M1  : constant HP_Mask := Compute_HP_Mask (HP_Key, Buf (PN_Offset + 4 .. PN_Offset + 19));
         M2  : constant HP_Mask := Compute_HP_Mask (HP_Key, Mid (PN_Offset + 4 .. PN_Offset + 19));
      begin
         pragma Assert (for all I in 1 .. 16 => S2 (I) = S1 (I));
         Lemma_Spec_AES_ECB_Ext
            (Spec_AES_RK (HP_Key), Spec_AES_RK (HP_Key), 10, S1, S2);
         pragma Assert (M2 = M1);
         Remove_Header_Protection
           (HP_Key, Is_Long_Header, PN_Offset, Work, Packet_Len, Out_PL, St2);
         pragma Assert (St2 = Ok);
         pragma Assert (Work (1) = Buf (1));
         pragma Assert (Out_PL = PN_Len);
         pragma Assert (Mid (PN_Offset) = (Buf (PN_Offset) xor M1 (2)));
         pragma Assert (Work (PN_Offset) = (Mid (PN_Offset) xor M2 (2)));
         pragma Assert (Work (PN_Offset) = Buf (PN_Offset));
         if Out_PL >= 2 then
            pragma Assert (Work (PN_Offset + 1) = Buf (PN_Offset + 1));
         end if;
         if Out_PL >= 3 then
            pragma Assert (Work (PN_Offset + 2) = Buf (PN_Offset + 2));
         end if;
         if Out_PL >= 4 then
            pragma Assert (Work (PN_Offset + 3) = Buf (PN_Offset + 3));
         end if;
         pragma Assert
           (for all K in 0 .. Out_PL - 1 =>
              Work (PN_Offset + K) = Buf (PN_Offset + K));
         pragma Assert
           (for all I in Work'Range =>
              (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + Out_PL)
               then Work (I) = Mid (I) and then Mid (I) = Buf (I)));
      end;
      pragma Assert
        (for all I in Work'Range =>
           (if I = 1 then Work (I) = Buf (I)
            elsif I >= PN_Offset and then I < PN_Offset + PN_Len then Work (I) = Buf (I)
            else Work (I) = Buf (I)));
      pragma Assert (for all I in Work'Range => Work (I) = Buf (I));
   end Lemma_Header_Protection_Roundtrip;

end Sparquic.Crypto;
