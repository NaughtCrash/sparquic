pragma SPARK_Mode (On);

with Interfaces;

package body Sparquic.Crypto is

   procedure Derive_Packet_Keys_384
     (Secret : SHA384_Digest;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   is
      Dummy_H   : AES128_Block;
      Key_Label : constant String := (if Is_V2 then "quicv2 key" else "quic key");
      IV_Label  : constant String := (if Is_V2 then "quicv2 iv" else "quic iv");
      HP_Label  : constant String := (if Is_V2 then "quicv2 hp" else "quic hp");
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
      Dummy_H   : AES128_Block;
      Key_Label : constant String := (if Is_V2 then "quicv2 key" else "quic key");
      IV_Label  : constant String := (if Is_V2 then "quicv2 iv" else "quic iv");
      HP_Label  : constant String := (if Is_V2 then "quicv2 hp" else "quic hp");
   begin
      Keys        := Zero_Keys;
      Keys.Alg    := Alg;
      Keys.Is_V2  := Is_V2;
      Keys.Secret := Secret;
      HKDF_Expand_Label (Secret, IV_Label, Keys.IV);
      if Alg = AEAD_AES_128_GCM then
         HKDF_Expand_Label (Secret, Key_Label, Keys.Key);
         HKDF_Expand_Label (Secret, HP_Label,  Keys.HP);
         AES_Expand (Keys.Key, Keys.AES_RK, Keys.GCM_H);
         AES_Expand (Keys.HP,  Keys.HP_RK,  Dummy_H);
      else
         HKDF_Expand_Label (Secret, Key_Label, Keys.Key_256);
         HKDF_Expand_Label (Secret, HP_Label,  Keys.HP_256);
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

   procedure Derive_Initial_Keys_Version
     (Version     : U32;
      Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   is
      Is_V2          : constant Boolean := Version = 16#6B33_43CF#;
      Salt           : constant Byte_Array (1 .. 20) :=
        (if Is_V2 then QUIC_V2_Initial_Salt else QUIC_V1_Initial_Salt);
      Initial_Secret : constant SHA256_Digest :=
        HKDF_Extract
          (Salt => Salt,
           IKM  => Client_DCID.Data (1 .. Client_DCID.Length));
      Client_Secret  : SHA256_Digest;
      Server_Secret  : SHA256_Digest;
   begin
      HKDF_Expand_Label (Initial_Secret, "client in", Client_Secret);
      HKDF_Expand_Label (Initial_Secret, "server in", Server_Secret);

      Derive_Packet_Keys_Alg (Client_Secret, AEAD_AES_128_GCM, Client_Keys, Is_V2 => Is_V2);
      Derive_Packet_Keys_Alg (Server_Secret, AEAD_AES_128_GCM, Server_Keys, Is_V2 => Is_V2);
   end Derive_Initial_Keys_Version;

   procedure Derive_Initial_Keys
     (Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   is
   begin
      Derive_Initial_Keys_Version (16#0000_0001#, Client_DCID, Client_Keys, Server_Keys);
   end Derive_Initial_Keys;

   function Compute_Nonce
     (IV : GCM_Nonce;
      PN : Packet_Number_Value) return GCM_Nonce
   is
      Result : GCM_Nonce := IV;
   begin
      for I in 0 .. 7 loop
         pragma Loop_Invariant (True);
         Result (12 - I) := Result (12 - I)
           xor Byte (U64 (Interfaces.Shift_Right (Interfaces.Unsigned_64 (PN), 8 * I)) and 16#FF#);
      end loop;
      return Result;
   end Compute_Nonce;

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
      Sample     : AES128_Block;
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      for I in 1 .. 16 loop
         Sample (I) := Buf (PN_Offset + 3 + I);
      end loop;

      Mask    := Compute_HP_Mask (HP_Key, Sample);
      Buf (1) := Buf (1) xor (Mask (1) and First_Mask);

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (for all J in Buf'Range =>
              (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                 Buf (J) = Buf_Old (J)));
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
      Sample     : AES128_Block;
      Mask       : HP_Mask;
      First_Mask : constant Byte := (if Is_Long_Header then 16#0F# else 16#1F#);
      Buf_Old    : constant Byte_Array := Buf with Ghost;
   begin
      if PN_Offset + 19 > Packet_Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      for I in 1 .. 16 loop
         Sample (I) := Buf (PN_Offset + 3 + I);
      end loop;

      Mask    := Compute_HP_Mask_Keys (Keys, Sample);
      Buf (1) := Buf (1) xor (Mask (1) and First_Mask);

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (for all J in Buf'Range =>
              (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                 Buf (J) = Buf_Old (J)));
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
      Sample     : AES128_Block;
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

      for I in 1 .. 16 loop
         Sample (I) := Buf (PN_Offset + 3 + I);
      end loop;

      Mask     := Compute_HP_Mask (HP_Key, Sample);
      Unmasked := Buf (1) xor (Mask (1) and First_Mask);
      Buf (1)  := Unmasked;

      PN_Len := Natural (Unmasked and 16#03#) + 1;

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = Unmasked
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
      Sample     : AES128_Block;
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

      for I in 1 .. 16 loop
         Sample (I) := Buf (PN_Offset + 3 + I);
      end loop;

      Mask     := Compute_HP_Mask_Keys (Keys, Sample);
      Unmasked := Buf (1) xor (Mask (1) and First_Mask);
      Buf (1)  := Unmasked;

      PN_Len := Natural (Unmasked and 16#03#) + 1;

      for I in 0 .. PN_Len - 1 loop
         Buf (PN_Offset + I) := Buf (PN_Offset + I) xor Mask (2 + I);
         pragma Loop_Invariant
           (Buf (1) = Unmasked
            and then (for all J in Buf'Range =>
                        (if J /= 1 and then (J < PN_Offset or else J >= PN_Offset + PN_Len) then
                           Buf (J) = Buf_Old (J))));
      end loop;

      Status := Ok;
   end Remove_Header_Protection_Keys;

end Sparquic.Crypto;
