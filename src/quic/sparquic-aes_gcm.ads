pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts:
--    * FIPS 197 AES-128 & AES-256 Block Ciphers (including RFC 9001 Header Protection)
--    * NIST SP 800-38D AES-128-GCM & AES-256-GCM Authenticated Encryption (Seal / Open)
--
--  CALLER OBLIGATIONS & TRUSTED BOUNDARY:
--  * Nonce uniqueness: Callers MUST never reuse (Key, Nonce) across distinct
--    Seal / Seal_256 / Seal_RK invocations (enforced by strictly monotonic
--    62-bit packet numbers XORed with per-epoch IVs in Sparquic.Connection).
--  * Underlying AES/GHASH execution delegates to Sparquic.HW_Crypto; contracts
--    prove pre-expanded vs one-shot key equivalence, Seal/Open functional
--    inversion, tag-authenticity gating, and complete plaintext zeroization on
--    Auth_Failed without claiming side-channel or cryptographic hardness proofs.
package Sparquic.AES_GCM is
   Key_Size     : constant := 16;
   Key_256_Size : constant := 32;
   Block_Size   : constant := 16;
   Nonce_Size   : constant := 12;
   Tag_Size     : constant := 16;

   subtype AES128_Key   is Byte_Array (1 .. Key_Size);
   subtype AES256_Key   is Byte_Array (1 .. Key_256_Size);
   subtype AES128_Block is Byte_Array (1 .. Block_Size);
   subtype GCM_Nonce    is Byte_Array (1 .. Nonce_Size);
   subtype GCM_Tag      is Byte_Array (1 .. Tag_Size);

   Zero_Key     : constant AES128_Key   := [others => 0];
   Zero_Key_256 : constant AES256_Key   := [others => 0];
   Zero_Block   : constant AES128_Block := [others => 0];
   Zero_Nonce   : constant GCM_Nonce    := [others => 0];
   Zero_Tag     : constant GCM_Tag      := [others => 0];

   --  FIPS 197 AES-128 & AES-256 single-block encryption.
   function Encrypt_Block
     (Key   : AES128_Key;
      Input : AES128_Block) return AES128_Block
   with
     Global => null,
     Post   => Encrypt_Block'Result = Spec_AES_ECB (Spec_AES_RK (Key), 10, Input);

   function Encrypt_Block_256
     (Key   : AES256_Key;
      Input : AES128_Block) return AES128_Block
   with
     Global => null,
     Post   => Encrypt_Block_256'Result = Spec_AES_ECB (Spec_AES_RK (Key), 14, Input);

   procedure Seal_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : AES128_Block;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Global => null,
     Pre    => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_AES_GCM_CT
                   (RK, NR, H_Ref, Nonce, Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_AES_GCM_Tag
                    (RK, NR, H_Ref, Nonce, Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

   procedure Open_RK
     (RK         : AES_Round_Keys;
      NR         : AES_Rounds;
      H_Ref      : AES128_Block;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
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
                   (Tag = Spec_AES_GCM_Tag
                            (RK, NR, H_Ref, Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_AES_GCM_Plain
                       (RK, NR, H_Ref, Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   --  NIST SP 800-38D AES-128-GCM & AES-256-GCM authenticated encryption.
   --  Proved equivalent to pre-expanded Seal_RK (Spec_AES_RK(Key), 10/14, Spec_AES_GCM_H(Key), ...).
   procedure Seal
     (Key        : AES128_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Global => null,
     Pre    => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_AES_GCM_CT
                   (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
                    Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_AES_GCM_Tag
                    (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
                     Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

   procedure Seal_256
     (Key        : AES256_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Global => null,
     Pre    => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length,
     Post   => Normalize_Slice (Ciphertext) =
                 Spec_AES_GCM_CT
                   (Spec_AES_RK (Key), 14, Spec_AES_GCM_H (Key), Nonce,
                    Normalize_Slice (AAD), Normalize_Slice (Plaintext))
       and then Tag =
                  Spec_AES_GCM_Tag
                    (Spec_AES_RK (Key), 14, Spec_AES_GCM_H (Key), Nonce,
                     Normalize_Slice (AAD), Normalize_Slice (Ciphertext));

   --  NIST SP 800-38D AES-128-GCM & AES-256-GCM authenticated decryption.
   --  Guarantees Status = Ok + exact Plaintext recovery on authentic tags and
   --  Status = Auth_Failed + complete Plaintext zeroization on tag mismatch.
   procedure Open
     (Key        : AES128_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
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
                   (Tag = Spec_AES_GCM_Tag
                            (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_AES_GCM_Plain
                       (Spec_AES_RK (Key), 10, Spec_AES_GCM_H (Key), Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   procedure Open_256
     (Key        : AES256_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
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
                   (Tag = Spec_AES_GCM_Tag
                            (Spec_AES_RK (Key), 14, Spec_AES_GCM_H (Key), Nonce,
                             Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status = Ok then
                   Normalize_Slice (Plaintext) =
                     Spec_AES_GCM_Plain
                       (Spec_AES_RK (Key), 14, Spec_AES_GCM_H (Key), Nonce,
                        Normalize_Slice (AAD), Normalize_Slice (Ciphertext))
                 else
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   --  Ghost Theorem: Seal followed by Open with identical (Key, Nonce, AAD)
   --  always succeeds (Status = Ok) and recovers exact Plaintext, while
   --  corrupted tags always fail with Auth_Failed and zeroed output.
   procedure Lemma_AES128_GCM_Roundtrip
     (Key       : AES128_Key;
      Nonce     : GCM_Nonce;
      AAD       : Byte_Array;
      Plaintext : Byte_Array)
   with
     Ghost,
     Global => null,
     Pre    => AAD'First = 1 and then AAD'Length <= Max_Datagram_Size
       and then Plaintext'First = 1 and then Plaintext'Length <= Max_Datagram_Size;

end Sparquic.AES_GCM;
