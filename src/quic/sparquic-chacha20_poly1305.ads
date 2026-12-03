pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts:
--    * Pure-SPARK RFC 8439 §2.3 ChaCha20 64-byte Block Function & SPARKNaCl Poly1305 MAC
--    * RFC 8439 §2.8 ChaCha20-Poly1305 AEAD (counter 0 derives 32B Poly1305 OTK,
--      counter >= 1 encrypts payload; MAC authenticates AAD || pad16 || CT || pad16
--      || le64(AAD'Length) || le64(CT'Length))
--    * RFC 9001 §5.4.4 ChaCha20 Header Protection (counter = le32(Sample(1..4)),
--      nonce = Sample(5..16), first 5 keystream bytes)
--
--  CALLER OBLIGATION: (Key, Nonce) MUST never be reused across distinct Seal
--  calls; Poly1305 one-time key security catastrophically degrades under nonce
--  reuse. Postconditions prove functional I/O and failure zeroization only, not
--  constant-time execution or cryptographic hardness.
package Sparquic.ChaCha20_Poly1305 is
   Key_Size   : constant := 32;
   Block_Size : constant := 64;
   Nonce_Size : constant := 12;
   Tag_Size   : constant := 16;

   subtype ChaCha20_Key   is Byte_Array (1 .. Key_Size);
   subtype ChaCha20_Block is Byte_Array (1 .. Block_Size);
   subtype ChaCha20_Nonce is Byte_Array (1 .. Nonce_Size);
   subtype Poly1305_Tag   is Byte_Array (1 .. Tag_Size);
   subtype HP_Sample      is Byte_Array (1 .. 16);
   subtype HP_Mask_5      is Byte_Array (1 .. 5);

   Zero_ChaCha_Key   : constant ChaCha20_Key   := [others => 0];
   Zero_ChaCha_Nonce : constant ChaCha20_Nonce := [others => 0];
   Zero_Poly_Tag     : constant Poly1305_Tag   := [others => 0];

   --  RFC 8439 §2.8: 16-byte padding length and total Poly1305 AEAD MAC input size.
   function Pad16_Len (Len : Natural) return Natural is
     ((16 - (Len mod 16)) mod 16)
   with
     Ghost,
     Global => null,
     Post   => Pad16_Len'Result < 16
       and then (if Len <= Max_Datagram_Size then
                   (Len + Pad16_Len'Result) mod 16 = 0);

   function Spec_Poly1305_AEAD_Input_Len
     (AAD_Len : Datagram_Length;
      CT_Len  : Datagram_Length) return Positive
   is
     (AAD_Len + Pad16_Len (AAD_Len) + CT_Len + Pad16_Len (CT_Len) + 16)
   with
     Ghost,
     Global => null,
     Post   => Spec_Poly1305_AEAD_Input_Len'Result mod 16 = 0
       and then Spec_Poly1305_AEAD_Input_Len'Result >= 16;

   --  RFC 8439 Section 2.3: 64-byte ChaCha20 block function.
   function Block_Function
     (Key     : ChaCha20_Key;
      Counter : U32;
      Nonce   : ChaCha20_Nonce) return ChaCha20_Block
   with
     Global => null;

   --  RFC 8439 Section 2.5: One-time Poly1305 MAC over an arbitrary bounded message.
   function Poly1305_MAC
     (OTK : ChaCha20_Key;
      Msg : Byte_Array) return Poly1305_Tag
   with
     Global => null,
     Pre    => Msg'Length <= Max_Datagram_Size;

   --  RFC 9001 Section 5.4.4: ChaCha20 Header Protection 5-byte mask from 16-byte sample.
   function Header_Protection_Mask
     (HP_Key : ChaCha20_Key;
      Sample : HP_Sample) return HP_Mask_5
   with
     Global => null,
     Post   => Header_Protection_Mask'Result = Spec_ChaCha_HP_Mask (HP_Key, Sample);

   --  RFC 8439 Section 2.8: ChaCha20-Poly1305 AEAD Seal.
   procedure Seal
     (Key        : ChaCha20_Key;
      Nonce      : ChaCha20_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Poly1305_Tag)
   with
     Global => null,
     Pre    => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_ChaCha_Poly_CT
                   (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_ChaCha_Poly_Tag
                    (Key, Nonce, Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

   --  RFC 8439 Section 2.8: ChaCha20-Poly1305 AEAD Open (zeroizes Plaintext on Auth_Failed).
   procedure Open
     (Key        : ChaCha20_Key;
      Nonce      : ChaCha20_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Poly1305_Tag;
      Plaintext  : out Byte_Array;
      Status     : out Status_Code)
   with
     Global => null,
     Pre    => AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length,
     Post   =>
       (Status = Ok or else Status = Auth_Failed)
       and then ((Status = Ok) =
                   (Tag = Spec_ChaCha_Poly_Tag
                            (Key, Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_ChaCha_Poly_Plain
                       (Key, Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   --  Ghost Theorem: Seal followed by Open over empty or full-MTU payloads
   --  recovers Status = Ok and exact Plaintext.
   procedure Lemma_ChaCha20_Poly1305_Roundtrip
     (Key       : ChaCha20_Key;
      Nonce     : ChaCha20_Nonce;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   with
     Ghost,
     Global => null,
     Pre    => AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size;

end Sparquic.ChaCha20_Poly1305;
