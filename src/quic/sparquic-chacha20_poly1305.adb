pragma SPARK_Mode (On);

with Interfaces;
with SPARKNaCl;
with SPARKNaCl.MAC;

package body Sparquic.ChaCha20_Poly1305 is

   subtype W32 is Interfaces.Unsigned_32;
   use type W32;
   use type Interfaces.Integer_32;

   type State_Words is array (0 .. 15) of W32;

   function Read_LE32 (B : Byte_Array; Pos : Positive) return W32
   with
     Pre => Pos >= B'First and then B'Last >= Pos and then B'Last - Pos >= 3,
     Inline
   is
   begin
      return
        W32 (B (Pos))
        or Interfaces.Shift_Left (W32 (B (Pos + 1)), 8)
        or Interfaces.Shift_Left (W32 (B (Pos + 2)), 16)
        or Interfaces.Shift_Left (W32 (B (Pos + 3)), 24);
   end Read_LE32;

   procedure Quarter_Round (S : in out State_Words; A, B, C, D : Natural)
   with
     Pre => A <= 15 and then B <= 15 and then C <= 15 and then D <= 15,
     Inline
   is
   begin
      S (A) := S (A) + S (B);
      S (D) := Interfaces.Rotate_Left (S (D) xor S (A), 16);
      S (C) := S (C) + S (D);
      S (B) := Interfaces.Rotate_Left (S (B) xor S (C), 12);
      S (A) := S (A) + S (B);
      S (D) := Interfaces.Rotate_Left (S (D) xor S (A), 8);
      S (C) := S (C) + S (D);
      S (B) := Interfaces.Rotate_Left (S (B) xor S (C), 7);
   end Quarter_Round;

   function Block_Function
     (Key : ChaCha20_Key; Counter : U32; Nonce : ChaCha20_Nonce)
      return ChaCha20_Block
   is
      Init_S : State_Words := [others => 0];
      Work_S : State_Words;
      Out_B  : ChaCha20_Block := [others => 0];
      W      : W32;
   begin
      Init_S (0) := 16#6170_7865#;
      Init_S (1) := 16#3320_646E#;
      Init_S (2) := 16#7962_2D32#;
      Init_S (3) := 16#6B20_6574#;
      Init_S (4) := Read_LE32 (Key, 1);
      Init_S (5) := Read_LE32 (Key, 5);
      Init_S (6) := Read_LE32 (Key, 9);
      Init_S (7) := Read_LE32 (Key, 13);
      Init_S (8) := Read_LE32 (Key, 17);
      Init_S (9) := Read_LE32 (Key, 21);
      Init_S (10) := Read_LE32 (Key, 25);
      Init_S (11) := Read_LE32 (Key, 29);
      Init_S (12) := W32 (Counter);
      Init_S (13) := Read_LE32 (Nonce, 1);
      Init_S (14) := Read_LE32 (Nonce, 5);
      Init_S (15) := Read_LE32 (Nonce, 9);

      Work_S := Init_S;
      for R in 1 .. 10 loop
         pragma Loop_Invariant (True);
         Quarter_Round (Work_S, 0, 4, 8, 12);
         Quarter_Round (Work_S, 1, 5, 9, 13);
         Quarter_Round (Work_S, 2, 6, 10, 14);
         Quarter_Round (Work_S, 3, 7, 11, 15);
         Quarter_Round (Work_S, 0, 5, 10, 15);
         Quarter_Round (Work_S, 1, 6, 11, 12);
         Quarter_Round (Work_S, 2, 7, 8, 13);
         Quarter_Round (Work_S, 3, 4, 9, 14);
      end loop;

      for I in 0 .. 15 loop
         pragma Loop_Invariant (True);
         W := Work_S (I) + Init_S (I);
         Out_B (4 * I + 1) := Byte (W and 16#FF#);
         Out_B (4 * I + 2) := Byte (Interfaces.Shift_Right (W, 8) and 16#FF#);
         Out_B (4 * I + 3) := Byte (Interfaces.Shift_Right (W, 16) and 16#FF#);
         Out_B (4 * I + 4) := Byte (Interfaces.Shift_Right (W, 24) and 16#FF#);
      end loop;
      return Out_B;
   end Block_Function;

   function Poly1305_MAC
     (OTK : ChaCha20_Key; Msg : Byte_Array) return Poly1305_Tag
   is
      Raw_K : constant SPARKNaCl.Bytes_32 :=
        [for I in SPARKNaCl.Index_32 =>
           SPARKNaCl.Byte (OTK (1 + Natural (I)))];
      K     : SPARKNaCl.MAC.Poly_1305_Key;
      Len   : constant SPARKNaCl.I32 := SPARKNaCl.I32 (Msg'Length);
      M_Buf : SPARKNaCl.Byte_Seq (0 .. Len - 1) := [others => 0];
      Tag   : SPARKNaCl.Bytes_16;
   begin
      SPARKNaCl.MAC.Construct (K => K, X => Raw_K);
      for I in 0 .. Msg'Length - 1 loop
         pragma Loop_Invariant (True);
         M_Buf (SPARKNaCl.I32 (I)) := SPARKNaCl.Byte (Msg (Msg'First + I));
      end loop;

      SPARKNaCl.MAC.Onetimeauth (Output => Tag, M => M_Buf, K => K);
      return
        [for I in 1 .. Tag_Size => Byte (Tag (SPARKNaCl.Index_16 (I - 1)))];
   end Poly1305_MAC;

   function Header_Protection_Mask
     (HP_Key : ChaCha20_Key; Sample : HP_Sample) return HP_Mask_5
   is
   begin
      return HW_Crypto.ChaCha_HP_Mask (HP_Key, Sample);
   end Header_Protection_Mask;

   procedure Seal
     (Key        : ChaCha20_Key;
      Nonce      : ChaCha20_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Poly1305_Tag)
   is
   begin
      HW_Crypto.ChaCha_Poly_Seal (Key, Nonce, AAD, Plaintext, Ciphertext, Tag);
   end Seal;

   procedure Open
     (Key        : ChaCha20_Key;
      Nonce      : ChaCha20_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Poly1305_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   is
      St : Status_Code;
   begin
      HW_Crypto.ChaCha_Poly_Open (Key, Nonce, AAD, Ciphertext, Tag, Plaintext, St);
      if St = Ok then
         Status := Ok;
      else
         Plaintext := [others => 0];
         Status    := Auth_Failed;
      end if;
   end Open;

   procedure Lemma_ChaCha20_Poly1305_Roundtrip
     (Key       : ChaCha20_Key;
      Nonce     : ChaCha20_Nonce;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   is
      CT  : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Dec : Byte_Array (1 .. Plaintext'Length) := [others => 0];
      Tag : Poly1305_Tag;
      St  : Status_Code;
   begin
      Seal (Key, Nonce, AAD, Plaintext, CT, Tag);
      Lemma_Spec_ChaCha_Ext
        (Key, Key, Nonce, Nonce,
         Normalize_Slice (AAD), Normalize_Slice (AAD),
         Normalize_Slice (CT),
         Spec_ChaCha_Poly_CT
           (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext)));
      Lemma_ChaCha_Poly_Involution
        (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext));
      Open (Key, Nonce, AAD, CT, Tag, Dec, St);
      pragma Assert (St = Ok);
      pragma Assert (Normalize_Slice (Dec) = Normalize_Slice (Plaintext));
      pragma Assert (for all I in Plaintext'Range => Dec (I) = Plaintext (I));
   end Lemma_ChaCha20_Poly1305_Roundtrip;

end Sparquic.ChaCha20_Poly1305;
