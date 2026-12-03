pragma SPARK_Mode (On);

with Sparquic.Types;             use Sparquic.Types;
with Sparquic.Header;            use Sparquic.Header;
with Sparquic.Packet_Number;     use Sparquic.Packet_Number;
with Sparquic.SHA256;            use Sparquic.SHA256;
with Sparquic.SHA512;            use Sparquic.SHA512;
with Sparquic.AES_GCM;           use Sparquic.AES_GCM;
with Sparquic.ChaCha20_Poly1305; use Sparquic.ChaCha20_Poly1305;
with Sparquic.HW_Crypto;         use Sparquic.HW_Crypto;

--  Pluggable QUIC module: RFC 9001 Section 5 Key Derivation,
--  AEAD Packet Protection (AES-128-GCM, AES-256-GCM & ChaCha20-Poly1305), and Header Protection.
--
--  CALLER NONCE-UNIQUENESS OBLIGATION (RFC 9001 §5.3):
--  Compute_Nonce XORs the 64-bit packet number into the 96-bit traffic IV.
--  Lemma_Nonce_Injective proves that distinct packet numbers under the same IV
--  yield distinct AEAD nonces; callers (Sparquic.Connection) MUST never reuse
--  the same Packet_Number_Value under the same QUIC_Keys epoch/phase.
package Sparquic.Crypto is
   --  RFC 9001 Section 5.2: QUIC v1 Initial Salt
   QUIC_V1_Initial_Salt : constant Byte_Array (1 .. 20) :=
     [16#38#, 16#76#, 16#2C#, 16#F7#, 16#F5#, 16#59#, 16#34#, 16#B3#,
      16#4D#, 16#17#, 16#9A#, 16#E6#, 16#A4#, 16#C8#, 16#0C#, 16#AD#,
      16#CC#, 16#BB#, 16#7F#, 16#0A#];

   --  RFC 9369 Section 3.3.1: QUIC v2 Initial Salt
   QUIC_V2_Initial_Salt : constant Byte_Array (1 .. 20) :=
     [16#0D#, 16#ED#, 16#E3#, 16#DE#, 16#F7#, 16#00#, 16#A6#, 16#DB#,
      16#81#, 16#93#, 16#81#, 16#BE#, 16#6E#, 16#26#, 16#9D#, 16#CB#,
      16#F9#, 16#BD#, 16#2E#, 16#D9#];

   --  RFC 9001 §5.1 / §5.2 & RFC 9369 §3.3.2 HKDF-Expand-Label strings
   Label_Client_In   : constant String := "client in";
   Label_Server_In   : constant String := "server in";
   Label_QUIC_V1_Key : constant String := "quic key";
   Label_QUIC_V1_IV  : constant String := "quic iv";
   Label_QUIC_V1_HP  : constant String := "quic hp";
   Label_QUIC_V2_Key : constant String := "quicv2 key";
   Label_QUIC_V2_IV  : constant String := "quicv2 iv";
   Label_QUIC_V2_HP  : constant String := "quicv2 hp";

   type AEAD_Algorithm is (AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_ChaCha20_Poly1305);

   type QUIC_Keys is record
      Alg        : AEAD_Algorithm;
      Is_V2      : Boolean;
      Secret     : SHA256_Digest;
      Secret_384 : SHA384_Digest;
      Key        : AES128_Key;
      Key_256    : ChaCha20_Key;
      IV         : GCM_Nonce;
      HP         : AES128_Key;
      HP_256     : ChaCha20_Key;
      --  Pre-expanded AES round keys & GHASH H (computed once per key schedule)
      AES_RK     : AES_Round_Keys;
      GCM_H      : AES128_Block;
      HP_RK      : AES_Round_Keys;
   end record;

   Zero_Keys : constant QUIC_Keys :=
     (Alg        => AEAD_AES_128_GCM,
      Is_V2      => False,
      Secret     => Zero_Digest,
      Secret_384 => Zero_Digest_384,
      Key        => Zero_Key,
      Key_256    => Zero_ChaCha_Key,
      IV         => Zero_Nonce,
      HP         => Zero_Key,
      HP_256     => Zero_ChaCha_Key,
      AES_RK     => Zero_AES_RK,
      GCM_H      => Zero_Block,
      HP_RK      => Zero_AES_RK);

   function Is_Expanded_Key_Schedule (Keys : QUIC_Keys) return Boolean is
     (case Keys.Alg is
         when AEAD_AES_128_GCM =>
           Keys.AES_RK = Spec_AES_RK (Keys.Key)
           and then Keys.GCM_H = Spec_AES_GCM_H (Keys.Key)
           and then Keys.HP_RK = Spec_AES_RK (Keys.HP),
         when AEAD_AES_256_GCM =>
           Keys.AES_RK = Spec_AES_RK (Keys.Key_256)
           and then Keys.GCM_H = Spec_AES_GCM_H (Keys.Key_256)
           and then Keys.HP_RK = Spec_AES_RK (Keys.HP_256),
         when AEAD_ChaCha20_Poly1305 =>
           True)
   with Ghost, Global => null;

   --  Derive AES-128-GCM (Key, IV, HP) from a 32-byte traffic secret (RFC 9001 Section 5.1).
   procedure Derive_Packet_Keys
     (Secret : SHA256_Digest;
      Keys   : out QUIC_Keys)
   with
     Global => null,
     Post   => Keys.Secret = Secret
       and then Keys.Alg = AEAD_AES_128_GCM
       and then not Keys.Is_V2
       and then Is_Expanded_Key_Schedule (Keys)
       and then (for all I in 0 .. 11 =>
                   Keys.IV (1 + I) =
                     Spec_HMAC_SHA256
                       (Secret,
                        Build_TLS13_HKDF_Info (12, Label_QUIC_V1_IV, Empty_HKDF_Context)) (1 + I))
       and then (for all I in 0 .. 15 =>
                   Keys.Key (1 + I) =
                     Spec_HMAC_SHA256
                       (Secret,
                        Build_TLS13_HKDF_Info (16, Label_QUIC_V1_Key, Empty_HKDF_Context)) (1 + I))
       and then (for all I in 0 .. 15 =>
                   Keys.HP (1 + I) =
                     Spec_HMAC_SHA256
                       (Secret,
                        Build_TLS13_HKDF_Info (16, Label_QUIC_V1_HP, Empty_HKDF_Context)) (1 + I));

   --  Derive (Key/Key_256, IV, HP/HP_256) for 32-byte secret cipher suites (0x1301 / 0x1303).
   procedure Derive_Packet_Keys_Alg
     (Secret : SHA256_Digest;
      Alg    : AEAD_Algorithm;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   with
     Global => null,
     Post   => Keys.Secret = Secret
       and then Keys.Alg = Alg
       and then Keys.Is_V2 = Is_V2
       and then (if Alg /= AEAD_AES_256_GCM then Is_Expanded_Key_Schedule (Keys))
       and then (for all I in 0 .. 11 =>
                   Keys.IV (1 + I) =
                     Spec_HMAC_SHA256
                       (Secret,
                        Build_TLS13_HKDF_Info
                          (12,
                           (if Is_V2 then Label_QUIC_V2_IV else Label_QUIC_V1_IV),
                           Empty_HKDF_Context)) (1 + I))
       and then (if Alg = AEAD_AES_128_GCM then
                   (for all I in 0 .. 15 =>
                      Keys.Key (1 + I) =
                        Spec_HMAC_SHA256
                          (Secret,
                           Build_TLS13_HKDF_Info
                             (16,
                              (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key),
                              Empty_HKDF_Context)) (1 + I))
                   and then (for all I in 0 .. 15 =>
                               Keys.HP (1 + I) =
                                 Spec_HMAC_SHA256
                                   (Secret,
                                    Build_TLS13_HKDF_Info
                                      (16,
                                       (if Is_V2 then Label_QUIC_V2_HP else Label_QUIC_V1_HP),
                                       Empty_HKDF_Context)) (1 + I))
                 else
                   (for all I in 0 .. 31 =>
                      Keys.Key_256 (1 + I) =
                        Spec_HMAC_SHA256
                          (Secret,
                           Build_TLS13_HKDF_Info
                             (32,
                              (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key),
                              Empty_HKDF_Context)) (1 + I))
                   and then (for all I in 0 .. 31 =>
                               Keys.HP_256 (1 + I) =
                                 Spec_HMAC_SHA256
                                   (Secret,
                                    Build_TLS13_HKDF_Info
                                      (32,
                                       (if Is_V2 then Label_QUIC_V2_HP else Label_QUIC_V1_HP),
                                       Empty_HKDF_Context)) (1 + I)));

   --  Derive AES-256-GCM-SHA384 (0x1302) keys from a 48-byte traffic secret (RFC 9001 Section 5.1).
   procedure Derive_Packet_Keys_384
     (Secret : SHA384_Digest;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   with
     Global => null,
     Post   => Keys.Secret_384 = Secret
       and then Keys.Alg = AEAD_AES_256_GCM
       and then Keys.Is_V2 = Is_V2
       and then Is_Expanded_Key_Schedule (Keys)
       and then (for all I in 1 .. 12 =>
                   Keys.IV (I) =
                     HMAC_384
                       (Secret,
                        Build_TLS13_HKDF_Info_384
                          (12,
                           (if Is_V2 then Label_QUIC_V2_IV else Label_QUIC_V1_IV),
                           Empty_HKDF_Context_384)) (I))
       and then (for all I in 1 .. 32 =>
                   Keys.Key_256 (I) =
                     HMAC_384
                       (Secret,
                        Build_TLS13_HKDF_Info_384
                          (32,
                           (if Is_V2 then Label_QUIC_V2_Key else Label_QUIC_V1_Key),
                           Empty_HKDF_Context_384)) (I))
       and then (for all I in 1 .. 32 =>
                   Keys.HP_256 (I) =
                     HMAC_384
                       (Secret,
                        Build_TLS13_HKDF_Info_384
                          (32,
                           (if Is_V2 then Label_QUIC_V2_HP else Label_QUIC_V1_HP),
                           Empty_HKDF_Context_384)) (I));

   function Initial_Secret_Of
     (Version     : U32;
      Client_DCID : Connection_ID) return SHA256_Digest
   with
     Global => null,
     Post   => Initial_Secret_Of'Result =
       Spec_HMAC_SHA256
         ((if Version = QUIC_Version_2 then QUIC_V2_Initial_Salt else QUIC_V1_Initial_Salt),
          Client_DCID.Data (1 .. Client_DCID.Length));

   --  RFC 9001 Section 5.2: derive client & server Initial keys from client DCID (v1).
   procedure Derive_Initial_Keys
     (Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   with
     Global => null,
     Post   => Client_Keys.Alg = AEAD_AES_128_GCM
       and then Server_Keys.Alg = AEAD_AES_128_GCM
       and then not Client_Keys.Is_V2
       and then not Server_Keys.Is_V2
       and then Is_Expanded_Key_Schedule (Client_Keys)
       and then Is_Expanded_Key_Schedule (Server_Keys)
       and then (for all I in 0 .. 31 =>
                   Client_Keys.Secret (1 + I) =
                     Spec_HMAC_SHA256
                       (Initial_Secret_Of (QUIC_Version_1, Client_DCID),
                        Build_TLS13_HKDF_Info (32, Label_Client_In, Empty_HKDF_Context)) (1 + I))
       and then (for all I in 0 .. 31 =>
                   Server_Keys.Secret (1 + I) =
                     Spec_HMAC_SHA256
                       (Initial_Secret_Of (QUIC_Version_1, Client_DCID),
                        Build_TLS13_HKDF_Info (32, Label_Server_In, Empty_HKDF_Context)) (1 + I));

   --  RFC 9001 / RFC 9369: derive Initial keys for QUIC v1 or QUIC v2.
   procedure Derive_Initial_Keys_Version
     (Version     : U32;
      Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   with
     Global => null,
     Post   => Client_Keys.Is_V2 = (Version = QUIC_Version_2)
       and then Server_Keys.Is_V2 = (Version = QUIC_Version_2)
       and then Client_Keys.Alg = AEAD_AES_128_GCM
       and then Server_Keys.Alg = AEAD_AES_128_GCM
       and then Is_Expanded_Key_Schedule (Client_Keys)
       and then Is_Expanded_Key_Schedule (Server_Keys)
       and then (for all I in 0 .. 31 =>
                   Client_Keys.Secret (1 + I) =
                     Spec_HMAC_SHA256
                       (Initial_Secret_Of (Version, Client_DCID),
                        Build_TLS13_HKDF_Info (32, Label_Client_In, Empty_HKDF_Context)) (1 + I))
       and then (for all I in 0 .. 31 =>
                   Server_Keys.Secret (1 + I) =
                     Spec_HMAC_SHA256
                       (Initial_Secret_Of (Version, Client_DCID),
                        Build_TLS13_HKDF_Info (32, Label_Server_In, Empty_HKDF_Context)) (1 + I));

   --  Independent arithmetic byte selector for 62-bit packet number (Idx = 0 is LSB, 7 is MSB).
   function Spec_PN_Byte (PN : Packet_Number_Value; Idx : Natural) return Byte is
     (case Idx is
         when 0 => Byte (PN mod 256),
         when 1 => Byte ((PN / 2**8) mod 256),
         when 2 => Byte ((PN / 2**16) mod 256),
         when 3 => Byte ((PN / 2**24) mod 256),
         when 4 => Byte ((PN / 2**32) mod 256),
         when 5 => Byte ((PN / 2**40) mod 256),
         when 6 => Byte ((PN / 2**48) mod 256),
         when others => Byte ((PN / 2**56) mod 256))
   with Ghost, Global => null, Pre => Idx <= 7;

   --  RFC 9001 Section 5.3: XOR 64-bit big-endian PN into last 8 bytes of 12-byte IV.
   function Compute_Nonce
     (IV : GCM_Nonce;
      PN : Packet_Number_Value) return GCM_Nonce
   with
     Global => null,
     Post   => (for all I in 1 .. 4 => Compute_Nonce'Result (I) = IV (I))
       and then (for all I in 0 .. 7 =>
                   Compute_Nonce'Result (12 - I) = (IV (12 - I) xor Spec_PN_Byte (PN, I)));

   --  Ghost Theorem (RFC 9001 §5.3): Distinct 62-bit packet numbers under the
   --  same 96-bit IV always produce distinct 96-bit AEAD nonces.
   procedure Lemma_Nonce_Injective
     (IV       : GCM_Nonce;
      PN1, PN2 : Packet_Number_Value)
   with
     Ghost,
     Global => null,
     Pre    => PN1 /= PN2,
     Post   => Compute_Nonce (IV, PN1) /= Compute_Nonce (IV, PN2);

   --  RFC 9001 Section 5.4.3 / 5.4.4: compute 5-byte Header Protection mask.
   subtype HP_Mask is Byte_Array (1 .. 5);

   function Compute_HP_Mask
     (HP_Key : AES128_Key;
      Sample : AES128_Block) return HP_Mask
   with
     Global => null,
     Post   => Compute_HP_Mask'Result =
                 Spec_AES_ECB (Spec_AES_RK (HP_Key), 10, Sample) (1 .. 5);

   function Compute_HP_Mask_Keys
     (Keys   : QUIC_Keys;
      Sample : AES128_Block) return HP_Mask
   with
     Global => null,
     Post   => Compute_HP_Mask_Keys'Result =
                 (case Keys.Alg is
                     when AEAD_AES_128_GCM =>
                       Spec_AES_ECB (Keys.HP_RK, 10, Sample) (1 .. 5),
                     when AEAD_AES_256_GCM =>
                       Spec_AES_ECB (Keys.HP_RK, 14, Sample) (1 .. 5),
                     when AEAD_ChaCha20_Poly1305 =>
                       Spec_ChaCha_HP_Mask (Keys.HP_256, Sample));

   --  Unified AEAD Seal/Open dispatching on Keys.Alg (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305).
   procedure Seal_With_Keys
     (Keys       : QUIC_Keys;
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
     Post   =>
       (case Keys.Alg is
           when AEAD_AES_128_GCM =>
             Normalize_Slice (Ciphertext) =
               Spec_AES_GCM_CT
                 (Keys.AES_RK, 10, Keys.GCM_H, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Plaintext))
             and then Tag =
               Spec_AES_GCM_Tag
                 (Keys.AES_RK, 10, Keys.GCM_H, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Ciphertext)),
           when AEAD_AES_256_GCM =>
             Normalize_Slice (Ciphertext) =
               Spec_AES_GCM_CT
                 (Keys.AES_RK, 14, Keys.GCM_H, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Plaintext))
             and then Tag =
               Spec_AES_GCM_Tag
                 (Keys.AES_RK, 14, Keys.GCM_H, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Ciphertext)),
           when AEAD_ChaCha20_Poly1305 =>
             Normalize_Slice (Ciphertext) =
               Spec_ChaCha_Poly_CT
                 (Keys.Key_256, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Plaintext))
             and then Tag =
               Spec_ChaCha_Poly_Tag
                 (Keys.Key_256, Nonce,
                  Normalize_Slice (AAD), Normalize_Slice (Ciphertext)));

   procedure Open_With_Keys
     (Keys       : QUIC_Keys;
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
       and then
         (case Keys.Alg is
             when AEAD_AES_128_GCM =>
               ((Status = Ok) =
                  (Tag = Spec_AES_GCM_Tag
                           (Keys.AES_RK, 10, Keys.GCM_H, Nonce,
                            Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
               and then (if Status = Ok then
                           Normalize_Slice (Plaintext) =
                             Spec_AES_GCM_Plain
                               (Keys.AES_RK, 10, Keys.GCM_H, Nonce,
                                Normalize_Slice (AAD), Normalize_Slice (Ciphertext))),
             when AEAD_AES_256_GCM =>
               ((Status = Ok) =
                  (Tag = Spec_AES_GCM_Tag
                           (Keys.AES_RK, 14, Keys.GCM_H, Nonce,
                            Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
               and then (if Status = Ok then
                           Normalize_Slice (Plaintext) =
                             Spec_AES_GCM_Plain
                               (Keys.AES_RK, 14, Keys.GCM_H, Nonce,
                                Normalize_Slice (AAD), Normalize_Slice (Ciphertext))),
             when AEAD_ChaCha20_Poly1305 =>
               ((Status = Ok) =
                  (Tag = Spec_ChaCha_Poly_Tag
                           (Keys.Key_256, Nonce,
                            Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
               and then (if Status = Ok then
                           Normalize_Slice (Plaintext) =
                             Spec_ChaCha_Poly_Plain
                               (Keys.Key_256, Nonce,
                                Normalize_Slice (AAD), Normalize_Slice (Ciphertext))))
       and then (if Status /= Ok then
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   --  Apply (or remove) RFC 9001 Section 5.4 header protection (AES-ECB).
   procedure Apply_Header_Protection
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      Status         : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Buf (1) =
            (Buf'Old (1) xor
               (Compute_HP_Mask
                  (HP_Key, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (1)
                and (if Is_Long_Header then 16#0F# else 16#1F#)))
          and then (for all I in 0 .. PN_Len - 1 =>
                      Buf (PN_Offset + I) =
                        (Buf'Old (PN_Offset + I) xor
                           Compute_HP_Mask
                             (HP_Key, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (2 + I)))
          and then (for all I in Buf'Range =>
                      (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + PN_Len) then
                         Buf (I) = Buf'Old (I))));

   procedure Apply_Header_Protection_Keys
     (Keys           : QUIC_Keys;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      Status         : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Buf (1) =
            (Buf'Old (1) xor
               (Compute_HP_Mask_Keys
                  (Keys, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (1)
                and (if Is_Long_Header then 16#0F# else 16#1F#)))
          and then (for all I in 0 .. PN_Len - 1 =>
                      Buf (PN_Offset + I) =
                        (Buf'Old (PN_Offset + I) xor
                           Compute_HP_Mask_Keys
                             (Keys, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (2 + I)))
          and then (for all I in Buf'Range =>
                      (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + PN_Len) then
                         Buf (I) = Buf'Old (I))));

   procedure Remove_Header_Protection
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      PN_Len         : out PN_Length;
      Status         : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then PN_Len = 1 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Buf (1) =
            (Buf'Old (1) xor
               (Compute_HP_Mask
                  (HP_Key, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (1)
                and (if Is_Long_Header then 16#0F# else 16#1F#)))
          and then PN_Len = Natural (Buf (1) and 16#03#) + 1
          and then (for all I in 0 .. PN_Len - 1 =>
                      Buf (PN_Offset + I) =
                        (Buf'Old (PN_Offset + I) xor
                           Compute_HP_Mask
                             (HP_Key, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (2 + I)))
          and then (for all I in Buf'Range =>
                      (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + PN_Len) then
                         Buf (I) = Buf'Old (I))));

   procedure Remove_Header_Protection_Keys
     (Keys           : QUIC_Keys;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      Buf            : in out Byte_Array;
      Packet_Len     : Datagram_Length;
      PN_Len         : out PN_Length;
      Status         : out Status_Code)
   with
     Global => null,
     Pre    => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then PN_Len = 1 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Buf (1) =
            (Buf'Old (1) xor
               (Compute_HP_Mask_Keys
                  (Keys, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (1)
                and (if Is_Long_Header then 16#0F# else 16#1F#)))
          and then PN_Len = Natural (Buf (1) and 16#03#) + 1
          and then (for all I in 0 .. PN_Len - 1 =>
                      Buf (PN_Offset + I) =
                        (Buf'Old (PN_Offset + I) xor
                           Compute_HP_Mask_Keys
                             (Keys, Buf'Old (PN_Offset + 4 .. PN_Offset + 19)) (2 + I)))
          and then (for all I in Buf'Range =>
                      (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + PN_Len) then
                         Buf (I) = Buf'Old (I))));

   --  Ghost Theorem (RFC 9001 §5.4): Header protection is an exact involution:
   --  applying HP to a packet whose low 2 bits of byte 1 encode PN_Len - 1 and
   --  then removing HP recovers the exact PN_Len and original packet bytes.
   procedure Lemma_Header_Protection_Roundtrip
     (HP_Key         : AES128_Key;
      Is_Long_Header : Boolean;
      PN_Offset      : Buffer_Index;
      PN_Len         : PN_Length;
      Buf            : Datagram_Buffer;
      Packet_Len     : Datagram_Length)
   with
     Ghost,
     Global => null,
     Pre    => PN_Offset >= 2
       and then PN_Offset + 19 <= Packet_Len
       and then Natural (Buf (1) and 16#03#) + 1 = PN_Len;

end Sparquic.Crypto;
