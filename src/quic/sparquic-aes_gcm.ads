pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC pure-SPARK cryptography:
--    * FIPS 197 AES-128 & AES-256 Block Ciphers (including RFC 9001 Header Protection)
--    * NIST SP 800-38D AES-128-GCM & AES-256-GCM Authenticated Encryption (Seal / Open)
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
      Input : AES128_Block) return AES128_Block;

   function Encrypt_Block_256
     (Key   : AES256_Key;
      Input : AES128_Block) return AES128_Block;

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
     Pre => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length;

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
     Pre  => AAD'Length <= Max_Datagram_Size
       and then Ciphertext'Length <= Max_Datagram_Size
       and then Plaintext'Length = Ciphertext'Length,
     Post =>
       (Status = Ok or else Status = Auth_Failed)
       and then (if Status /= Ok then
                   (for all I in Plaintext'Range => Plaintext (I) = 0));

   --  NIST SP 800-38D AES-128-GCM & AES-256-GCM authenticated encryption.
   procedure Seal
     (Key        : AES128_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Pre => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length;

   procedure Seal_256
     (Key        : AES256_Key;
      Nonce      : GCM_Nonce;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out GCM_Tag)
   with
     Pre => AAD'Length <= Max_Datagram_Size
       and then Plaintext'Length <= Max_Datagram_Size
       and then Ciphertext'Length = Plaintext'Length;

   --  NIST SP 800-38D AES-128-GCM & AES-256-GCM authenticated decryption.
   --  Platinum security guarantee: on authentication failure (Auth_Failed),
   --  Plaintext is provably zeroed so no unauthenticated data is ever exposed.
   procedure Open
     (Key        : AES128_Key;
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

   procedure Open_256
     (Key        : AES256_Key;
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

end Sparquic.AES_GCM;
