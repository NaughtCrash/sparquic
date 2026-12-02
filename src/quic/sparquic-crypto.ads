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

   --  Derive AES-128-GCM (Key, IV, HP) from a 32-byte traffic secret (RFC 9001 Section 5.1).
   procedure Derive_Packet_Keys
     (Secret : SHA256_Digest;
      Keys   : out QUIC_Keys)
   with
     Post => Keys.Secret = Secret and then Keys.Alg = AEAD_AES_128_GCM;

   --  Derive (Key/Key_256, IV, HP/HP_256) for 32-byte secret cipher suites (0x1301 / 0x1303).
   procedure Derive_Packet_Keys_Alg
     (Secret : SHA256_Digest;
      Alg    : AEAD_Algorithm;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   with
     Post => Keys.Secret = Secret and then Keys.Alg = Alg and then Keys.Is_V2 = Is_V2;

   --  Derive AES-256-GCM-SHA384 (0x1302) keys from a 48-byte traffic secret (RFC 9001 Section 5.1).
   procedure Derive_Packet_Keys_384
     (Secret : SHA384_Digest;
      Keys   : out QUIC_Keys;
      Is_V2  : Boolean := False)
   with
     Post => Keys.Secret_384 = Secret and then Keys.Alg = AEAD_AES_256_GCM and then Keys.Is_V2 = Is_V2;

   --  RFC 9001 Section 5.2: derive client & server Initial keys from client DCID (v1).
   procedure Derive_Initial_Keys
     (Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys);

   --  RFC 9001 / RFC 9369: derive Initial keys for QUIC v1 or QUIC v2.
   procedure Derive_Initial_Keys_Version
     (Version     : U32;
      Client_DCID : Connection_ID;
      Client_Keys : out QUIC_Keys;
      Server_Keys : out QUIC_Keys)
   with
     Post => Client_Keys.Is_V2 = (Version = 16#6B33_43CF#)
       and then Server_Keys.Is_V2 = (Version = 16#6B33_43CF#);

   --  RFC 9001 Section 5.3: XOR 64-bit big-endian PN into last 8 bytes of 12-byte IV.
   function Compute_Nonce
     (IV : GCM_Nonce;
      PN : Packet_Number_Value) return GCM_Nonce;

   --  RFC 9001 Section 5.4.3 / 5.4.4: compute 5-byte Header Protection mask.
   subtype HP_Mask is Byte_Array (1 .. 5);

   function Compute_HP_Mask
     (HP_Key : AES128_Key;
      Sample : AES128_Block) return HP_Mask;

   function Compute_HP_Mask_Keys
     (Keys   : QUIC_Keys;
      Sample : AES128_Block) return HP_Mask;

   --  Unified AEAD Seal/Open dispatching on Keys.Alg (AES-128-GCM or ChaCha20-Poly1305).
   procedure Seal_With_Keys
     (Keys       : QUIC_Keys;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Pre => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length;

   procedure Open_With_Keys
     (Keys       : QUIC_Keys;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : GCM_Tag;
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
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then Buf = Buf'Old,
        others =>
          Status = Ok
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
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then Buf = Buf'Old,
        others =>
          Status = Ok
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
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then PN_Len = 1 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then PN_Len = Natural (Buf (1) and 16#03#) + 1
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
     Pre => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Packet_Len <= Buf'Last
       and then PN_Offset >= 2,
     Contract_Cases =>
       (PN_Offset + 4 + 16 - 1 > Packet_Len =>
          Status = Buffer_Too_Small and then PN_Len = 1 and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then PN_Len = Natural (Buf (1) and 16#03#) + 1
          and then (for all I in Buf'Range =>
                      (if I /= 1 and then (I < PN_Offset or else I >= PN_Offset + PN_Len) then
                         Buf (I) = Buf'Old (I))));

end Sparquic.Crypto;
