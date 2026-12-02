pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC pure-SPARK constant-time cryptography:
--    * RFC 8439 ChaCha20 Stream Cipher & Poly1305 Authenticator (TLS_CHACHA20_POLY1305_SHA256)
--    * RFC 9001 Section 5.4.4 ChaCha20 Header Protection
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

   --  RFC 8439 Section 2.3: 64-byte ChaCha20 block function.
   function Block_Function
     (Key     : ChaCha20_Key;
      Counter : U32;
      Nonce   : ChaCha20_Nonce) return ChaCha20_Block;

   --  RFC 8439 Section 2.5: One-time Poly1305 MAC over an arbitrary bounded message.
   function Poly1305_MAC
     (OTK : ChaCha20_Key;
      Msg : Byte_Array) return Poly1305_Tag
   with
     Pre => Msg'Length <= Max_Datagram_Size;

   --  RFC 9001 Section 5.4.4: ChaCha20 Header Protection 5-byte mask from 16-byte sample.
   function Header_Protection_Mask
     (HP_Key : ChaCha20_Key;
      Sample : HP_Sample) return HP_Mask_5;

   --  RFC 8439 Section 2.8: ChaCha20-Poly1305 AEAD Seal.
   procedure Seal
     (Key        : ChaCha20_Key;
      Nonce      : ChaCha20_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Poly1305_Tag)
   with
     Pre => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length;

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
     Pre  => AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length,
     Post =>
       (Status = Ok or else Status = Auth_Failed)
       and then (if Status /= Ok then
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

end Sparquic.ChaCha20_Poly1305;
